import base64, hashlib, io, json, os, sys
os.environ["DATABASE_URL"] = "sqlite:////tmp/cert-test.db"
os.environ["SECRET_KEY"] = "test-secret"
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
if os.path.exists("/tmp/cert-test.db"): os.remove("/tmp/cert-test.db")
from fastapi.testclient import TestClient
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding
from cryptography.x509 import ocsp
from app.main import app, init_db

init_db(); c = TestClient(app)
def login(u="admin@ideia.local", p="admin123"):
    r = c.post("/api/login", json={"username": u, "password": p}); assert r.status_code == 200, r.text
    return {"Authorization": "Bearer " + r.json()["token"]}
H = login()

def test_issue_rsa_ec_csr_and_chain():
    r = c.post("/api/certificados", headers=H, json={"titular": "Maria Teste", "empresa": "Loja X",
               "documento": "123.456.789-00", "email": "maria@loja.com", "tipo": "pessoal"})
    assert r.status_code == 200, r.text; cert = r.json()
    assert "NAO ICP-Brasil" in x509.load_pem_x509_certificate(
        base64.b64decode(c.post(f"/api/certificados/{cert['serial']}/exportar", headers=H,
        json={"formato": "pem"}).json()["conteudo_b64"])).subject.rfc4514_string()
    r2 = c.post("/api/certificados", headers=H, json={"titular": "Servidor", "tipo": "servidor",
                "algoritmo": "ECDSA-P256", "dominio": "sistema.loja.com.br"})
    assert r2.json()["algoritmo"] == "ECDSA-P256"
    key = ec.generate_private_key(ec.SECP256R1())
    csr = x509.CertificateSigningRequestBuilder().subject_name(
        x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "CSR User")])).sign(key, hashes.SHA256())
    r3 = c.post("/api/certificados", headers=H, json={"titular": "CSR User",
                "csr_pem": csr.public_bytes(serialization.Encoding.PEM).decode()})
    assert r3.status_code == 200 and not r3.json()["tem_chave_servidor"]
    # cadeia verifica: intermediária assina folha, raiz assina intermediária
    root = x509.load_pem_x509_certificate(c.get("/pki/raiz.pem").content)
    inter = x509.load_pem_x509_certificate(c.get("/pki/intermediaria.pem").content)
    root.public_key().verify(inter.signature, inter.tbs_certificate_bytes,
                             padding.PKCS1v15(), inter.signature_hash_algorithm)
    leaf = x509.load_pem_x509_certificate(base64.b64decode(c.post(
        f"/api/certificados/{cert['serial']}/exportar", headers=H, json={"formato": "pem"}
        ).json()["conteudo_b64"]))
    inter.public_key().verify(leaf.signature, leaf.tbs_certificate_bytes,
                              padding.PKCS1v15(), leaf.signature_hash_algorithm)
    # PFX com senha abre e traz chave
    pfx = base64.b64decode(c.post(f"/api/certificados/{cert['serial']}/exportar", headers=H,
        json={"formato": "pfx", "senha": "senha-forte-1"}).json()["conteudo_b64"])
    k, ct, chain = serialization.pkcs12.load_key_and_certificates(pfx, b"senha-forte-1")
    assert k is not None and len(chain) == 2
    return cert

def test_sign_verify_revoke_crl_ocsp():
    cert = [x for x in c.get("/api/certificados", headers=H).json() if x["tem_chave_servidor"]][0]
    from pypdf import PdfReader, PdfWriter
    w = PdfWriter(); w.add_blank_page(200, 200); buf = io.BytesIO(); w.write(buf); pdf = buf.getvalue()
    digest = hashlib.sha256(pdf).hexdigest()
    corpo = {"filename": "contrato.pdf", "pdf_b64": base64.b64encode(pdf).decode(),
             "cert_serial": cert["serial"], "consentimento": "Li e concordo"}
    # sem biometria não assina; sem aparelho cadastrado, manda cadastrar antes
    r = c.post("/api/assinar", headers={**H, "host": "localhost"}, json=corpo)
    assert r.status_code == 428 and "digital" in r.json()["detail"]
    r = c.post("/api/assinar/biometria/options", headers={**H, "host": "localhost"},
               json={"filename": "contrato.pdf", "cert_serial": cert["serial"],
                     "pdf_sha256": digest})
    assert r.status_code == 428 and "cadastre" in r.json()["detail"]
    assert "não guarda foto" in r.json()["detail"]
    # aparelho cadastrado (autenticador de teste ES256, como o do celular)
    import app.main as main
    chave = ec.generate_private_key(ec.SECP256R1()); nums = chave.public_key().public_numbers()
    cred_id = b"credencial-teste-assinatura"
    db = main.Session(); admin = db.query(main.User).filter_by(username="admin@ideia.local").first()
    db.add(main.WebAuthnCredential(
        username=admin.username, credential_id=main._b64e(cred_id), algorithm=-7,
        public_key=json.dumps({"x": main._b64e(nums.x.to_bytes(32, "big")),
                               "y": main._b64e(nums.y.to_bytes(32, "big"))}),
        rp_id="localhost", pw_fingerprint=main._pw_fingerprint(admin),
        device_name="Aparelho de teste"))
    db.commit(); db.close()
    contador = [0]
    def confirmar(options, adulterar=False):
        contador[0] += 1
        client_data = json.dumps(
            {"type": "webauthn.get", "challenge": options["publicKey"]["challenge"],
             "origin": "http://localhost", "crossOrigin": False}).encode()
        auth_data = (hashlib.sha256(b"localhost").digest() + bytes([0x05])
                     + contador[0].to_bytes(4, "big"))
        assinatura = chave.sign(auth_data + hashlib.sha256(client_data).digest(),
                                ec.ECDSA(hashes.SHA256()))
        if adulterar:
            assinatura = assinatura[:-1] + bytes([assinatura[-1] ^ 1])
        return {"id": main._b64e(cred_id), "rawId": main._b64e(cred_id),
                "type": "public-key",
                "response": {"clientDataJSON": main._b64e(client_data),
                             "authenticatorData": main._b64e(auth_data),
                             "signature": main._b64e(assinatura)}}
    def opcoes(sha=digest):
        r = c.post("/api/assinar/biometria/options", headers={**H, "host": "localhost"},
                   json={"filename": "contrato.pdf", "cert_serial": cert["serial"],
                         "pdf_sha256": sha})
        assert r.status_code == 200, r.text
        assert r.json()["publicKey"]["userVerification"] == "required"
        return r.json()
    # desafio amarrado a outro documento não assina este
    o = opcoes(hashlib.sha256(b"outro").hexdigest())
    r = c.post("/api/assinar", headers={**H, "host": "localhost"},
               json={**corpo, "challenge_id": o["challenge_id"],
                     "credential": confirmar(o)})
    assert r.status_code == 400
    # biometria adulterada não assina
    o = opcoes()
    r = c.post("/api/assinar", headers={**H, "host": "localhost"},
               json={**corpo, "challenge_id": o["challenge_id"],
                     "credential": confirmar(o, adulterar=True)})
    assert r.status_code == 401
    # confirmando a digital/rosto deste aparelho, assina
    o = opcoes()
    r = c.post("/api/assinar", headers={**H, "host": "localhost"},
               json={**corpo, "challenge_id": o["challenge_id"],
                     "credential": confirmar(o)})
    assert r.status_code == 200, r.text; d = r.json()
    assert d["pdf_assinado_b64"] and d["qr_svg"] and "WebAuthn" in d["biometria"]
    # PDF assinado: original + página do selo com QR impresso e acentos
    assinado = PdfReader(io.BytesIO(base64.b64decode(d["pdf_assinado_b64"])))
    assert len(assinado.pages) == 2
    selo = assinado.pages[1].extract_text()
    for trecho in ("IDEIA CERT DIGITAL", "Documento assinado eletronicamente",
                   "Aponte a câmera do celular", "para o QR Code e confira",
                   f"/verificar/{d['code']}", digest[:32], digest[32:],
                   "Digital/rosto deste aparelho", "não guarda foto",
                   "Certificado PRIVADO", "não é e-CPF"):
        assert trecho in selo, trecho
    v = c.get(f"/api-public/verificar/{d['code']}").json()
    assert v["assinante"] == cert["titular"] and "ICP-Brasil" in v["aviso"]
    assert "WebAuthn" in v["biometria"]
    ok = c.post(f"/api-public/verificar/{d['code']}/arquivo",
                json={"pdf_b64": base64.b64encode(pdf).decode()}).json()
    assert ok["integro"] is True
    # baixar PDF assinado: historico/verificacao, guardado cifrado, com login
    hist = c.get("/api/assinaturas", headers=H).json()
    assert hist[0]["tem_pdf"] and hist[0]["biometria"]
    assert hist[0]["download_url"].endswith("/pdf")
    assert v["tem_pdf"] and "Baixar PDF assinado" in c.get(f"/verificar/{d['code']}").text
    dl = c.get(hist[0]["download_url"], headers=H)
    assert dl.status_code == 200 and dl.content.startswith(b"%PDF")
    assert "assinado-contrato.pdf" in dl.headers["content-disposition"]
    baixado = PdfReader(io.BytesIO(dl.content))
    assert len(baixado.pages) == 2 and "QR Code" in baixado.pages[1].extract_text()
    assert c.get(hist[0]["download_url"]).status_code == 401
    # assinatura antiga (sem PDF guardado): comprovante com selo + QR
    db = main.Session()
    db.add(main.SignatureRec(code="antigo123", company_id=0, filename="velho.pdf",
                             doc_sha256=digest, signature_b64="", cert_serial=cert["serial"],
                             signer=cert["titular"], consent="", signed_by="admin@ideia.local"))
    db.commit(); db.close()
    comp = c.get("/api/assinaturas/antigo123/pdf", headers=H)
    assert comp.status_code == 200 and "comprovante" in comp.headers["content-disposition"]
    texto_comp = PdfReader(io.BytesIO(comp.content)).pages[0].extract_text()
    for trecho in ("Comprovante de assinatura eletrônica", "Aponte a câmera",
                   "/verificar/antigo123", digest[:32], "não ficava"):
        assert trecho in texto_comp, trecho
    bad = c.post(f"/api-public/verificar/{d['code']}/arquivo",
                 json={"pdf_b64": base64.b64encode(pdf + b"x").decode()}).json()
    assert bad["integro"] is False
    # revoga -> CRL contém serial e OCSP responde REVOKED
    assert c.post(f"/api/certificados/{cert['serial']}/revogar", headers=H,
                  json={"motivo": "teste"}).status_code == 200
    crl = x509.load_pem_x509_crl(c.get("/pki/crl.pem").content)
    assert crl.get_revoked_certificate_by_serial_number(int(cert["serial"], 16)) is not None
    inter = x509.load_pem_x509_certificate(c.get("/pki/intermediaria.pem").content)
    leaf = x509.load_pem_x509_certificate(base64.b64decode(c.post(
        f"/api/certificados/{cert['serial']}/exportar", headers=H, json={"formato": "pem"}
        ).json()["conteudo_b64"]))
    req = ocsp.OCSPRequestBuilder().add_certificate(leaf, inter, hashes.SHA256()).build()
    resp = ocsp.load_der_ocsp_response(c.post("/ocsp", content=req.public_bytes(
        serialization.Encoding.DER), headers={"Content-Type": "application/ocsp-request"}).content)
    assert resp.certificate_status == ocsp.OCSPCertStatus.REVOKED

def test_tenant_isolation_trial_and_api_key():
    base = {"nome": "Ana Silva", "empresa": "Ana Ltda", "documento": "529.982.247-25",
            "email": "ana@ana.com", "whatsapp": "5599999999999",
            "password": "senha12345", "password2": "senha12345", "plano": "essencial", "aceite": True}
    # cadastro seguro: nome completo, CPF válido, WhatsApp BR, senhas iguais, aceite
    for ruim in ({**base, "nome": "Ana"}, {**base, "documento": "111.111.111-11"},
                 {**base, "whatsapp": "123"}, {**base, "password2": "outra12345"},
                 {**base, "aceite": False}):
        assert c.post("/api/cadastro-teste", json=ruim).status_code == 400
    r = c.post("/api/cadastro-teste", json=base)
    # mesmo CPF/CNPJ não cadastra duas vezes
    assert c.post("/api/cadastro-teste", json={**base, "email": "outra@ana.com"}).status_code == 400
    assert r.status_code == 200, r.text
    ha = {"Authorization": "Bearer " + r.json()["token"]}
    mine = c.post("/api/certificados", headers=ha, json={"titular": "Ana"}).json()
    assert c.get("/api/certificados", headers=ha).json()[0]["serial"] == mine["serial"]
    assert all(x["company_id"] == r.json()["company_id"]
               for x in c.get("/api/certificados", headers=ha).json())
    # operador emite só com aprovação
    c.post("/api/usuarios", headers=ha, json={"nome": "Op", "email": "op@ana.com",
           "senha": "senha12345", "role": "operador"})
    ho = login("op@ana.com", "senha12345")
    pend = c.post("/api/certificados", headers=ho, json={"titular": "Funcionario"}).json()
    assert pend["pendente_aprovacao"]
    dec = c.post(f"/api/solicitacoes/{pend['id']}/decidir", headers=ha, json={"aprovar": True}).json()
    assert dec["status"] == "aprovada" and dec["serial"]
    key = c.post("/api/api-keys", headers=ha, json={"nome": "Drogaria"}).json()["api_key"]
    st = c.get(f"/api/v1/certificados/{mine['serial']}", headers={"X-API-Key": key})
    assert st.status_code == 200 and st.json()["status"] == "ativo"
    assert c.get(f"/api/v1/certificados/{mine['serial']}").status_code == 401
    # checkout sem token MP: honesto, não simula
    assert c.post("/api/planos/checkout", headers=ha, json={"plano": "essencial"}).status_code == 503
    dash = c.get("/api/dashboard", headers=H).json()
    assert dash["total"] >= 4 and dash["empresas"] >= 1

def test_pwa_e_biometria_aparelho():
    m = c.get("/manifest.webmanifest"); assert m.status_code == 200
    d = m.json(); assert d["name"] == "IDEIA CERT DIGITAL" and d["display"] == "standalone"
    assert {i["sizes"] for i in d["icons"]} >= {"192x192", "512x512"}
    assert c.get("/sw.js").status_code == 200
    for p in ("/icon-192.png", "/icon-512.png", "/apple-touch-icon.png"):
        r = c.get(p); assert r.status_code == 200 and r.content[:4] == b"\x89PNG"
    page = c.get("/").text
    assert "Adicionar à área de trabalho" in page and "Entrar com digital / rosto" in page
    assert "Confirmar biometria e assinar PDF" in page
    assert "Cadastrar digital / rosto neste aparelho" in page
    assert "não guarda foto do rosto" in page and "página do selo com QR Code" in page
    assert "beforeinstallprompt" in page and "Digital / rosto neste aparelho" in page
    # seta voltar no topo só nas abas posteriores (não no Dashboard)
    assert 'id="backBtn"' in page and "function voltar()" in page
    assert "backBtn.classList.toggle('show',v!='dashboard')" in page
    # padronização DJ v1.6.1: login primeiro ao reabrir (token só na sessão
    # da aba, sessão antiga apagada), NÃO SOU CLIENTE mantém teste 7 dias
    assert "sessionStorage.getItem('icd_token')" in page
    assert "localStorage.removeItem('icd_token')" in page
    assert "localStorage.setItem('icd_token'" not in page
    assert "NÃO SOU CLIENTE — teste grátis 7 dias" in page
    assert "if(qs.get('teste')==='1'&&!token)mostrarCadastro()" in page
    # olhinho em toda senha: login, cadastro x2, MP dashboard x2, PFX,
    # novo usuário, MP configurações x2 (9 campos, 9 olhinhos)
    assert page.count('type="password"') == 9 and page.count("👁️") == 9
    for campo in ("lp", "cp", "cp2", "mpTokD", "mpSecD", "pfxSenha", "rs", "mpTok", "mpSec"):
        assert f"{campo}.type={campo}.type=='password'?'text':'password'" in page, campo
    # senha do PFX em tela com voltar (não mais prompt sem olhinho)
    assert "pedirSenhaPfx" in page and "Senha para proteger o arquivo PFX" not in page
    # voltar também nos modais secundários (PFX e MINHA IDEIA)
    assert page.count('aria-label="Voltar"') >= 3
    # sem aparelho cadastrado: login por biometria avisa em português (404)
    r = c.post("/api/auth/passkeys/login/options", headers={"host": "localhost"}, json={"username": "ana@ana.com"})
    assert r.status_code == 404 and "cadastre" in r.json()["detail"]
    # cadastrar aparelho exige login; com login gera desafio só deste aparelho
    assert c.post("/api/auth/passkeys/register/options", json={}).status_code == 401
    r = c.post("/api/auth/passkeys/register/options", headers={**H, "host": "localhost"}, json={})
    assert r.status_code == 200, r.text
    pk = r.json()["publicKey"]
    assert pk["authenticatorSelection"]["authenticatorAttachment"] == "platform"
    assert pk["authenticatorSelection"]["userVerification"] == "required"
    creds = c.get("/api/auth/passkeys", headers={**H, "host": "localhost"}).json()["credentials"]
    assert len(creds) == 1 and creds[0]["this_address"]  # aparelho do teste de assinatura

def test_admin_bloqueia_cliente_e_mp_token():
    # cliente novo (CNPJ válido) entra, admin bloqueia -> login/sessão 403, desbloqueia -> volta
    r = c.post("/api/cadastro-teste", json={"nome": "Beto Lima", "empresa": "Beto Ltda",
               "documento": "11.222.333/0001-81", "email": "beto@beto.com",
               "whatsapp": "(99) 98888-7777", "password": "senha12345",
               "password2": "senha12345", "plano": "essencial", "aceite": True})
    assert r.status_code == 200, r.text
    cid, hb = r.json()["company_id"], {"Authorization": "Bearer " + r.json()["token"]}
    dash = c.get("/api/dashboard", headers=H).json()
    assert any(x["id"] == cid and not x["bloqueado"] for x in dash["clientes"])
    assert c.post(f"/api/empresas/{cid}/bloquear", headers=hb, json={"bloquear": True}).status_code == 403
    assert c.post(f"/api/empresas/{cid}/bloquear", headers=H, json={"bloquear": True}).json()["bloqueado"]
    assert c.get("/api/me", headers=hb).status_code == 403
    assert c.post("/api/login", json={"username": "beto@beto.com", "password": "senha12345"}).status_code == 403
    assert not c.post(f"/api/empresas/{cid}/bloquear", headers=H, json={"bloquear": False}).json()["bloqueado"]
    assert c.post("/api/login", json={"username": "beto@beto.com", "password": "senha12345"}).status_code == 200
    # token MP: só plataforma salva, nunca volta na tela
    assert c.post("/api/config/mercadopago", headers=hb, json={"access_token": "x"}).status_code == 403
    assert c.post("/api/config/mercadopago", headers=H, json={"access_token": "APP_USR-teste"}).status_code == 200
    cfg = c.get("/api/config", headers=H).json()
    assert cfg["mp_conectado"] and "APP_USR" not in str(cfg)

def test_link_revenda_pagamento_libera_e_comissao(monkeypatch):
    import app.main as main
    # sem token MP: conta nasce aguardando pagamento, sem fingir cobrança
    db = main.Session(); db.query(main.Setting).filter_by(key="mp_token_enc").delete(); db.commit(); db.close()
    assert c.post("/api/revendedores", json={"nome": "Sem Login"}).status_code == 401
    r = c.post("/api/revendedores", headers=H, json={
        "nome": "Paulo Parceiro", "email": "paulo@parceiro.com", "whatsapp": "(99) 97777-6666",
        "pix_key": "paulo@parceiro.com", "comissao_pct": 10})
    assert r.status_code == 201, r.text
    parceiro = r.json(); code = parceiro["code"]
    assert parceiro["link"].endswith("/revenda/" + code)
    assert c.get("/api-public/revenda/nao-existe").status_code == 404
    info = c.get(f"/api-public/revenda/{code}").json()
    assert info["parceiro"] == "Paulo Parceiro" and not info["mp_conectado"]
    assert "link de revenda" in c.get("/").text and "Preencher dados e pagar" in c.get(f"/revenda/{code}").text
    dados = {"nome": "Carla Cliente", "empresa": "Carla Ltda", "documento": "111.444.777-35",
             "email": "carla@carla.com", "whatsapp": "(99) 96666-5555",
             "password": "senha12345", "password2": "senha12345", "plano": "essencial", "aceite": True}
    r = c.post(f"/api-public/revenda/{code}/cadastro", json=dados)
    assert r.status_code == 201, r.text
    assert r.json()["link_pagamento"] is None and "aguardando pagamento" in r.json()["mensagem"]
    hc = login("carla@carla.com", "senha12345")  # login/senha já valem
    assert c.get("/api/me", headers=hc).json()["ativo"] is False
    assert c.post("/api/certificados", headers=hc, json={"titular": "Carla"}).status_code == 403
    assert c.get("/api/revendedores", headers=hc).status_code == 403
    # conecta MP (só no sistema) e simula API: preferência + pagamento aprovado
    assert c.post("/api/config/mercadopago", headers=H,
                  json={"access_token": "APP_USR-teste-revenda"}).status_code == 200
    class Resp:
        def __init__(self, payload): self.payload = payload
        def read(self): return __import__("json").dumps(self.payload).encode()
        def __enter__(self): return self
        def __exit__(self, *a): return False
    estado = {}
    def fake_urlopen(req, timeout=30):
        url = req.full_url
        if "checkout/preferences" in url:
            pref = __import__("json").loads(req.data)
            estado["ref"] = pref["external_reference"]
            assert pref["items"][0]["unit_price"] == 49.90
            return Resp({"init_point": "https://mp.exemplo/pagar"})
        assert "/v1/payments/" in url
        return Resp({"status": "approved", "transaction_amount": 49.90,
                     "external_reference": estado["ref"]})
    monkeypatch.setattr(main.urllib.request, "urlopen", fake_urlopen)
    # cliente do link paga em Meu plano (comissão do parceiro preservada)
    r = c.post("/api/planos/checkout", headers=hc, json={"plano": "essencial"})
    assert r.status_code == 200 and r.json()["link_pagamento"] == "https://mp.exemplo/pagar"
    assert c.post("/webhooks/mercadopago", json={"data": {"id": "123"}}).status_code == 200
    assert c.get("/api/me", headers=hc).json()["ativo"] is True  # liberou após pagamento
    assert c.post("/api/certificados", headers=hc, json={"titular": "Carla Cliente"}).status_code == 200
    dash = c.get("/api/dashboard", headers=H).json()
    rev = [x for x in dash["revendedores"] if x["code"] == code][0]
    assert rev["indicados"] == 1 and rev["vendas_aprovadas"] == 1
    assert rev["comissao_a_receber"] == 4.99  # 10% de R$ 49,90
    com = [x for x in dash["comissoes"] if x["parceiro"] == "Paulo Parceiro"][0]
    assert com["comissao_status"] == "a_receber" and com["cliente"] == "Carla Ltda"
    assert c.post(f"/api/comissoes/{com['id']}/recebida", headers=hc, json={}).status_code == 403
    assert c.post(f"/api/comissoes/{com['id']}/recebida", headers=H, json={}).json()["comissao_status"] == "recebida"
    # novo cliente pelo link já cai direto no pagamento
    dados2 = {**dados, "nome": "Diego Cliente", "empresa": "Diego Ltda",
              "documento": "390.533.447-05", "email": "diego@diego.com"}
    r = c.post(f"/api-public/revenda/{code}/cadastro", json=dados2)
    assert r.status_code == 201 and r.json()["link_pagamento"] == "https://mp.exemplo/pagar"
    assert r.json()["login"] == "diego@diego.com"

def test_webhook_get_amigavel_e_post_continua_seguro():
    import app.main as main
    r = c.get("/webhooks/mercadopago")
    assert r.status_code == 200, r.text
    assert "text/html" in r.headers["content-type"]
    assert "Este endereço é só para colar no Mercado Pago" in r.text
    assert "Abrir esta página no navegador não configura" in r.text
    assert "/webhooks/mercadopago" in r.text
    assert "Método não permitido" not in r.text

    # Com chave secreta configurada, um POST sem a assinatura do Mercado
    # Pago continua recusado: a página GET não afrouxa a segurança.
    db = main.Session()
    anterior = main.dec(main.get_setting(db, "mp_webhook_secret_enc") or "")
    main.set_setting(db, "mp_webhook_secret_enc", main.enc("segredo-teste-webhook"))
    db.commit(); db.close()
    try:
        r = c.post("/webhooks/mercadopago?data.id=123", json={"data": {"id": "123"}})
        assert r.status_code == 401, r.text
    finally:
        db = main.Session()
        main.set_setting(db, "mp_webhook_secret_enc", main.enc(anterior) if anterior else "")
        db.commit(); db.close()

def test_mp_status_sessao_e_salvar_separado():
    # sessão longa (30 dias) e /api/me renova (deslizante)
    import base64 as _b64, json as _json, time as _time
    tok = H["Authorization"][7:]
    payload = _json.loads(_b64.urlsafe_b64decode(tok.split(".")[0] + "=="))
    assert payload["exp"] - _time.time() > 29 * 24 * 3600
    me = c.get("/api/me", headers=H).json(); assert me["token"]
    # salva só token -> status real conectado, sem expor valor
    r = c.post("/api/config/mercadopago", headers=H,
               json={"access_token": "APP_USR-teste-fake", "webhook_secret": ""})
    assert r.status_code == 200, r.text; d = r.json()
    assert d["mp_conectado"] and d["mp_token_salvo"] and not d["mp_webhook_secret_salva"]
    assert "APP_USR-teste-fake" not in r.text and "conectado" in d["mensagem"]
    dash = c.get("/api/dashboard", headers=H).json()
    assert dash["mp_conectado"] and "Access Token salvo" in dash["mp_status_texto"]
    # salva só a chave (token vazio) -> não apaga o token
    r = c.post("/api/config/mercadopago", headers=H,
               json={"access_token": "", "webhook_secret": "segredo-webhook-teste"})
    d = r.json(); assert d["mp_token_salvo"] and d["mp_webhook_secret_salva"]
    assert "segredo-webhook-teste" not in r.text
    # salva só token novo (chave vazia) -> não apaga a chave
    r = c.post("/api/config/mercadopago", headers=H,
               json={"access_token": "APP_USR-teste-fake-2", "webhook_secret": "  "})
    d = r.json(); assert d["mp_token_salvo"] and d["mp_webhook_secret_salva"]
    # tudo vazio com algo salvo: mantém e avisa claro
    r = c.post("/api/config/mercadopago", headers=H, json={"access_token": "", "webhook_secret": ""})
    assert r.status_code == 200 and "mantido" in r.json()["mensagem"]
    page = c.get("/").text
    assert "já salvo — deixe vazio para manter" in page and "mp_status_texto" in page

def test_minha_ideia_chat_rafael_e_caixa_admin(monkeypatch):
    ha = login("ana@ana.com", "senha12345")
    # dúvida de uso: Rafael responde na hora, sem virar ideia
    r = c.post("/api/minha-ideia", headers=ha,
               json={"texto": "Como assinar um PDF aqui no sistema?"})
    assert r.status_code == 201, r.text
    assert r.json()["tipo"] == "duvida" and "Assinatura" in r.json()["resposta"]
    # pedido individual/configurável: Rafael FAZ só na conta dela (feita)
    r = c.post("/api/minha-ideia", headers=ha,
               json={"texto": "Quero mudar a cor da interface para verde"})
    d = r.json(); assert d["ideia"]["status"] == "feita" and d["tema"] == "verde"
    assert "somente na sua conta" in d["resposta"]
    assert c.get("/api/me", headers=ha).json()["tema"] == "verde"
    assert c.get("/api/me", headers=H).json()["tema"] == "padrao"  # admin intacto
    # ideia de código/estrutura: aguarda o administrador, sem promessa
    r = c.post("/api/minha-ideia", headers=ha,
               json={"texto": "Quero um botão novo de relatório no sistema"})
    d = r.json(); assert d["ideia"]["status"] == "pendente"
    assert "aguardando o administrador Renilson" in d["resposta"]
    ideia_id = d["ideia"]["id"]
    # fora do sistema: encaminha sem responder o assunto
    r = c.post("/api/minha-ideia", headers=ha,
               json={"texto": "Qual o melhor time de futebol do Brasil?"})
    assert r.json()["ideia"]["status"] == "pendente"
    assert "fora do meu atendimento" in r.json()["resposta"]
    # preço: nunca afirma valor, encaminha ao administrador
    r = c.post("/api/minha-ideia", headers=ha,
               json={"texto": "Quanto custa o plano do sistema?"})
    assert "R$" not in r.json()["resposta"] and r.json()["ideia"]["status"] == "pendente"
    # certificado privado nunca é ICP-Brasil oficial
    r = c.post("/api/minha-ideia", headers=ha,
               json={"texto": "Esse certificado é e-CPF A1 oficial ICP-Brasil?"})
    assert "PRIVADOS" in r.json()["resposta"] and "não são e-CPF" in r.json()["resposta"]
    # segredo colado no chat é mascarado no registro
    c.post("/api/minha-ideia", headers=ha,
           json={"texto": "meu token: APP_USR-segredo123 no sistema"})
    msgs = c.get("/api/minha-ideia", headers=ha).json()["mensagens"]
    assert not any("APP_USR-segredo123" in m["texto"] for m in msgs)
    # caixa: cliente 403, admin vê pendentes/feitas e conversa
    assert c.get("/api-admin/ideias", headers=ha).status_code == 403
    assert c.post("/api/minha-ideia", headers=H,
                  json={"texto": "admin não usa o chat do cliente"}).status_code == 403
    caixa = c.get("/api-admin/ideias", headers=H).json()
    assert caixa["pendentes"] >= 3 and caixa["feitas"] >= 1
    assert any(i["id"] == ideia_id for i in caixa["items"])
    # admin responde na conversa e decide; cliente vê
    uid = [i for i in caixa["items"] if i["id"] == ideia_id][0]["user_id"]
    assert c.post(f"/api-admin/ideias/{uid}/responder", headers=ha,
                  json={"texto": "cliente não responde pela caixa"}).status_code == 403
    assert c.post(f"/api-admin/ideias/{uid}/responder", headers=H,
                  json={"texto": "Recebido, vou analisar."}).status_code == 201
    r = c.patch(f"/api-admin/ideias/{ideia_id}", headers=H, json={"status": "aprovada"})
    assert r.json()["ideia"]["status"] == "aprovada"
    msgs = c.get("/api/minha-ideia", headers=ha).json()["mensagens"]
    assert any(m["sender"] == "admin" and "aprovada" in m["texto"] for m in msgs)
    # vigia: sem token não existe; com token lista pendentes/feitas sem contato
    assert c.get("/api-vigia/ideias").status_code == 404
    monkeypatch.setenv("VIGIA_IDEIAS_TOKEN", "token-vigia-teste")
    assert c.get("/api-vigia/ideias",
                 headers={"X-Vigia-Token": "errado"}).status_code == 404
    vig = c.get("/api-vigia/ideias", headers={"X-Vigia-Token": "token-vigia-teste"}).json()
    assert vig["items"] and all("email" not in i and "whatsapp" not in i
                                for i in vig["items"])
    assert any(i["status"] == "feita" for i in vig["items"])
    # tela: botão flutuante, caixa admin, microfone pt-BR
    page = c.get("/").text
    for trecho in ("btnMinhaIdeia", "💡 MINHA IDEIA!", "Ideias dos clientes",
                   "SpeechRecognition", "rec.lang='pt-BR'", "data-tema"):
        assert trecho in page, trecho

def _png_teste(w=2, h=3):
    import struct, zlib
    def chunk(tipo, dados):
        c = struct.pack(">I", len(dados)) + tipo + dados
        return c + struct.pack(">I", zlib.crc32(tipo + dados) & 0xffffffff)
    ihdr = struct.pack(">IIBBBBB", w, h, 8, 2, 0, 0, 0)
    raw = b"".join(b"\x00" + b"\x10\x20\x30" * w for _ in range(h))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr)
            + chunk(b"IDAT", zlib.compress(raw)) + chunk(b"IEND", b""))


def test_minha_ideia_anexo_foto_print_e_reparo():
    ha = login("ana@ana.com", "senha12345")
    hb = login("beto@beto.com", "senha12345")
    png = _png_teste()
    b64 = base64.b64encode(png).decode()
    # erro/bug com print: reparo automático, sem autorização, anexo no banco
    r = c.post("/api/minha-ideia", headers=ha, json={
        "texto": "Deu erro e travou na tela de certificados",
        "anexo_nome": "print erro.png", "anexo_base64": "data:image/png;base64," + b64})
    assert r.status_code == 201, r.text
    d = r.json()
    assert d["tipo"] == "reparo" and d["ideia"]["status"] == "reparo"
    assert "sem autorização" in d["resposta"] or "não precisa de autorização" in d["resposta"]
    assert "não consegui ler texto" in d["resposta"] and "2×3" in d["resposta"]
    assert "visão externa" not in d["resposta"]
    anexo = d["anexo"]; assert anexo["tipo"] == "image/png"
    assert anexo["largura"] == 2 and anexo["altura"] == 3
    assert d["mensagens"][0]["anexo"]["id"] == anexo["id"]
    # dono e admin veem; outro cliente 403; sem login 401
    url = f"/api/minha-ideia/anexos/{anexo['id']}"
    assert c.get(url, headers=ha).content == png
    assert c.get(url, headers=H).status_code == 200
    assert c.get(url, headers=hb).status_code == 403
    assert c.get(url).status_code == 401
    caixa = c.get("/api-admin/ideias", headers=H).json()
    assert caixa["reparos"] >= 1
    item = [i for i in caixa["items"] if i["id"] == d["ideia"]["id"]][0]
    assert item["anexo"]["id"] == anexo["id"]
    # concluir reparo avisa o cliente
    r = c.patch(f"/api-admin/ideias/{d['ideia']['id']}", headers=H,
                json={"status": "feita"})
    assert r.json()["ideia"]["status"] == "feita"
    msgs = c.get("/api/minha-ideia", headers=ha).json()["mensagens"]
    assert any("Reparo/pedido feito" in m["texto"] for m in msgs)
    # só foto, sem texto: pendente para o Renilson ver, sem fingir visão
    r = c.post("/api/minha-ideia", headers=ha, json={
        "texto": "", "anexo_nome": "foto.jpg",
        "anexo_base64": "/9j/4AAQSkZJRgABAQEASABIAAD/2wBDAP//////////////////////////////////////////////////////////////////////////////////////2wBDAf//////////////////////////////////////////////////////////////////////////////////////wAARCAABAAEDASIAAhEBAxEB/8QAFAABAAAAAAAAAAAAAAAAAAAACf/EABQQAQAAAAAAAAAAAAAAAAAAAAD/xAAUAQEAAAAAAAAAAAAAAAAAAAAA/8QAFBEBAAAAAAAAAAAAAAAAAAAAAP/aAAwDAQACEQMRAD8AvwH/2Q=="})
    assert r.status_code == 201 and r.json()["ideia"]["status"] == "pendente"
    assert r.json()["anexo"]["tipo"] == "image/jpeg"
    # tema claro com print: Rafael faz só na conta dela
    r = c.post("/api/minha-ideia", headers=ha, json={
        "texto": "Quero o tema escuro na interface",
        "anexo_nome": "print.webp",
        "anexo_base64": "UklGRiIAAABXRUJQVlA4IBYAAAAwAQCdASoBAAEADsD+JaQAA3AAAAAA"})
    assert r.json()["ideia"]["status"] == "feita" and r.json()["tema"] == "escuro"
    assert r.json()["anexo"]["tipo"] == "image/webp"
    # formulário/programação: pendente de autorização
    r = c.post("/api/minha-ideia", headers=ha, json={
        "texto": "Quero mudar o formulário e criar um campo novo"})
    assert r.json()["ideia"]["status"] == "pendente"
    assert "autorização" in r.json()["resposta"]
    # inválidos: disfarçado, cortado e maior que 3 MB
    falso = base64.b64encode(b"GIF89a" + b"\x00" * 50).decode()
    assert c.post("/api/minha-ideia", headers=ha, json={
        "texto": "segue print", "anexo_nome": "x.png",
        "anexo_base64": falso}).status_code == 400
    cortado = base64.b64encode(png[:30]).decode()
    assert c.post("/api/minha-ideia", headers=ha, json={
        "texto": "segue print", "anexo_nome": "x.png",
        "anexo_base64": cortado}).status_code == 400
    grande = base64.b64encode(png + b"\x00" * (3 * 1024 * 1024)).decode()
    assert c.post("/api/minha-ideia", headers=ha, json={
        "texto": "segue print", "anexo_nome": "x.png",
        "anexo_base64": grande}).status_code == 413
    page = c.get("/").text
    for trecho in ("+ 📎 Foto/print", "ideia_anexo", "anexoPreview",
                   "escolherAnexoIdeia", "reparo automático"):
        assert trecho in page, trecho


def test_rafael_le_print_ocr_e_responde_pela_tela():
    ha = login("ana@ana.com", "senha12345")
    b64 = "data:image/png;base64," + base64.b64encode(_png_teste()).decode()
    # print da Assinatura, sem texto: cita, reconhece a tela e orienta
    ocr = ("Assinatura Eletrônica\nCertificado ativo\nSelecione o PDF\n"
           "Confirmar biometria e assinar PDF\nBaixar PDF assinado")
    r = c.post("/api/minha-ideia", headers=ha, json={
        "texto": "", "anexo_nome": "print.png", "anexo_base64": b64,
        "anexo_ocr": ocr})
    assert r.status_code == 201, r.text
    d = r.json()
    assert d["tipo"] == "duvida", d
    assert "Li seu print" in d["resposta"] and "Na imagem aparece" in d["resposta"]
    assert "Assinatura Eletrônica" in d["resposta"]
    assert "visão externa" not in d["resposta"]
    assert d["anexo"]["ocr_texto"] == ocr
    # print de Certificados com texto do cliente
    ocr_cert = "Certificados\nCertificado ativo\nRenovar\nRevogar\nBaixar PEM"
    d = c.post("/api/minha-ideia", headers=ha, json={
        "texto": "Como renovo meu certificado?", "anexo_nome": "cert.png",
        "anexo_base64": b64, "anexo_ocr": ocr_cert}).json()
    assert "Li seu print" in d["resposta"] and "Certificados" in d["resposta"]
    # erro legível no print -> reparo automático
    d = c.post("/api/minha-ideia", headers=ha, json={
        "texto": "", "anexo_nome": "erro.png", "anexo_base64": b64,
        "anexo_ocr": "Erro ao assinar\nAlgo deu errado\nTentar novamente"}).json()
    assert d["tipo"] == "reparo" and "Li seu print" in d["resposta"]
    assert d["ideia"]["status"] == "reparo"
    # sem texto legível -> honesto, não finge, pendente
    d = c.post("/api/minha-ideia", headers=ha, json={
        "texto": "", "anexo_nome": "foto.png", "anexo_base64": b64,
        "anexo_ocr": ""}).json()
    assert "não consegui ler texto" in d["resposta"]
    assert d["ideia"]["status"] == "pendente"
    # segredo lido no print nunca é guardado nem citado
    d = c.post("/api/minha-ideia", headers=ha, json={
        "texto": "", "anexo_nome": "segredo.png", "anexo_base64": b64,
        "anexo_ocr": "Assinatura Eletrônica\nAPP_USR-segredo123"}).json()
    assert "segredo123" not in d["resposta"]
    assert "segredo123" not in d["anexo"]["ocr_texto"]
    # anexo_ocr acima do limite é recusado
    assert c.post("/api/minha-ideia", headers=ha, json={
        "texto": "segue print", "anexo_nome": "x.png",
        "anexo_base64": b64, "anexo_ocr": "a" * 12001}).status_code == 422

    html = c.get("/").text
    for trecho in ("lerPrintOCR", "Rafael está lendo seu print",
                   "tesseract.js@5", "anexo_ocr", "createWorker('por')",
                   "bolinha-gerando"):
        assert trecho in html, trecho

def test_172_whatsapp_desligado_killswitch():
    # Seguranca 28/12: nunca houve WhatsApp automatico/QR/bot aqui;
    # kill-switch fixo DESLIGADO, so wa.me manual do usuario.
    import app.main as main
    assert main.WHATSAPP_AUTOMATICO is False
    saude = c.get("/health").json()
    assert saude["versao"] == "1.7.2" and saude["whatsapp_automatico"] is False
    assert "desconectado por segurança" in saude["whatsapp_status"]
    assert "compartilhe manualmente" in saude["whatsapp_status"]
    html = c.get("/").text
    assert "WhatsApp desconectado por segurança" in html
    assert "Enviar no WhatsApp (manual)" in html
    assert "https://wa.me/55" in html  # compartilhamento manual mantido
