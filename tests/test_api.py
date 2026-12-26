import base64, io, os, sys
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
    from pypdf import PdfWriter
    w = PdfWriter(); w.add_blank_page(200, 200); buf = io.BytesIO(); w.write(buf); pdf = buf.getvalue()
    r = c.post("/api/assinar", headers=H, json={"filename": "contrato.pdf",
               "pdf_b64": base64.b64encode(pdf).decode(), "cert_serial": cert["serial"],
               "consentimento": "Li e concordo"})
    assert r.status_code == 200, r.text; d = r.json()
    assert d["pdf_assinado_b64"] and d["qr_svg"]
    v = c.get(f"/api-public/verificar/{d['code']}").json()
    assert v["assinante"] == cert["titular"] and "ICP-Brasil" in v["aviso"]
    ok = c.post(f"/api-public/verificar/{d['code']}/arquivo",
                json={"pdf_b64": base64.b64encode(pdf).decode()}).json()
    assert ok["integro"] is True
    # baixar PDF assinado: historico/verificacao, guardado cifrado, com login
    hist = c.get("/api/assinaturas", headers=H).json()
    assert hist[0]["tem_pdf"] and hist[0]["download_url"].endswith("/pdf")
    assert v["tem_pdf"] and "Baixar PDF assinado" in c.get(f"/verificar/{d['code']}").text
    dl = c.get(hist[0]["download_url"], headers=H)
    assert dl.status_code == 200 and dl.content.startswith(b"%PDF")
    assert "assinado-contrato.pdf" in dl.headers["content-disposition"]
    assert c.get(hist[0]["download_url"]).status_code == 401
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
    assert "beforeinstallprompt" in page and "Digital / rosto neste aparelho" in page
    # seta voltar no topo só nas abas posteriores (não no Dashboard)
    assert 'id="backBtn"' in page and "function voltar()" in page
    assert "backBtn.classList.toggle('show',v!='dashboard')" in page
    # sem aparelho cadastrado: login por biometria avisa em português (404)
    r = c.post("/api/auth/passkeys/login/options", headers={"host": "localhost"}, json={"username": "admin@ideia.local"})
    assert r.status_code == 404 and "cadastre" in r.json()["detail"]
    # cadastrar aparelho exige login; com login gera desafio só deste aparelho
    assert c.post("/api/auth/passkeys/register/options", json={}).status_code == 401
    r = c.post("/api/auth/passkeys/register/options", headers={**H, "host": "localhost"}, json={})
    assert r.status_code == 200, r.text
    pk = r.json()["publicKey"]
    assert pk["authenticatorSelection"]["authenticatorAttachment"] == "platform"
    assert pk["authenticatorSelection"]["userVerification"] == "required"
    assert c.get("/api/auth/passkeys", headers={**H, "host": "localhost"}).json()["credentials"] == []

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
