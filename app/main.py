"""IDEIA CERT DIGITAL — PKI privada da IDEIA TECNOLOGIA.

Certificados X.509 PRIVADOS (autoridade certificadora própria), assinatura
eletrônica de PDF, CRL/OCSP, empresas isoladas, planos e API de integração.
NÃO é certificação oficial ICP-Brasil: certificados daqui não são e-CPF,
e-CNPJ, A1 ou A3 oficiais e são identificados como privados em toda tela,
no assunto do certificado e na política do certificado.

Chaves da AC e chaves geradas no servidor ficam cifradas (Fernet) com chave
derivada de SECRET_KEY. Produção exige revisão especializada, HSM/KMS e
raiz offline — ver README. Pagamento/e-mail só com credenciais reais;
sem elas os endpoints avisam, nunca simulam. WhatsApp: NUNCA houve
envio automático/QR/bot neste sistema (só campo de cadastro e link
wa.me manual do usuário) e continua desligado por kill-switch fixo.
"""
import base64, hashlib, hmac, io, json, os, re, secrets, struct, time, unicodedata, urllib.request
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

from cryptography import x509
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509 import ocsp
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from pydantic import BaseModel, Field
from sqlalchemy import Column, DateTime, Float, Integer, LargeBinary, String, Text, create_engine
from sqlalchemy.orm import declarative_base, sessionmaker

BASE = Path(__file__).resolve().parent.parent
VERSAO = "1.7.2"
# SEGURANÇA WhatsApp (28/12/2026): kill-switch FIXO no código, padrão
# DESLIGADO e sem variável de ambiente para religar. Este sistema nunca
# teve envio automático, QR de conexão, bot ou conector não-oficial de
# WhatsApp — só o campo WhatsApp do cadastro e o botão manual wa.me
# (quem envia é o usuário, no aparelho dele). O QR que existe aqui é o
# selo de verificação da assinatura, não conexão de WhatsApp.
WHATSAPP_AUTOMATICO = False
WHATSAPP_STATUS = "WhatsApp desconectado por segurança — somente conexão oficial; compartilhe manualmente"
DB_URL = os.environ.get("DATABASE_URL", f"sqlite:///{BASE/'dados'/'cert.db'}")
for p in ("postgres://", "postgresql://"):
    if DB_URL.startswith(p):
        DB_URL = "postgresql+psycopg://" + DB_URL[len(p):]
if DB_URL.startswith("sqlite"):
    (BASE / "dados").mkdir(exist_ok=True)
DB_SCHEMA = os.environ.get("DB_SCHEMA", "ideia_cert")
_args = {"options": f"-csearch_path={DB_SCHEMA}"} if DB_URL.startswith("postgresql") else {}
engine = create_engine(DB_URL, pool_pre_ping=True, connect_args=_args)
Session = sessionmaker(bind=engine)
Base = declarative_base()
SECRET = os.environ.get("SECRET_KEY", "dev-only-troque-em-producao")
PUBLIC_URL = os.environ.get("PUBLIC_URL", "https://ideia-cert-digital.onrender.com").rstrip("/")
FERNET = Fernet(base64.urlsafe_b64encode(hashlib.sha256(SECRET.encode()).digest()))
PLANOS = {"essencial": {"nome": "Essencial", "preco": 49.90, "limite": 10},
          "profissional": {"nome": "Profissional", "preco": 99.90, "limite": 50},
          "empresarial": {"nome": "Empresarial", "preco": 199.90, "limite": 250}}
AVISO = "Certificado PRIVADO IDEIA TECNOLOGIA — não é e-CPF/e-CNPJ/A1/A3 oficial ICP-Brasil."


class Company(Base):
    __tablename__ = "companies"
    id = Column(Integer, primary_key=True)
    nome = Column(String(160)); documento = Column(String(30), default="")
    email = Column(String(160), default=""); whatsapp = Column(String(30), default="")
    plano = Column(String(30), default="essencial")
    reseller_id = Column(Integer, default=0, index=True)
    trial_expires_at = Column(DateTime(timezone=True), nullable=True)
    paid_until = Column(DateTime(timezone=True), nullable=True)
    active = Column(Integer, default=1)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class User(Base):
    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    username = Column(String(120), unique=True, nullable=False)  # e-mail
    nome = Column(String(160), default="")
    password_hash = Column(String(300), nullable=False)
    role = Column(String(40), default="operador")  # plataforma|admin|operador|leitura
    company_id = Column(Integer, default=0)  # 0 = IDEIA TECNOLOGIA (plataforma)
    mfa_secret_enc = Column(Text, nullable=True)
    active = Column(Integer, default=1)
    theme = Column(String(20), default="padrao")  # preferência individual (MINHA IDEIA!)


class WebAuthnCredential(Base):
    """Digital/rosto deste aparelho (WebAuthn): só a chave pública fica aqui."""
    __tablename__ = "webauthn_credentials"
    id = Column(Integer, primary_key=True)
    username = Column(String(160), index=True, nullable=False)
    credential_id = Column(String(700), unique=True, index=True, nullable=False)
    public_key = Column(Text, nullable=False)
    algorithm = Column(Integer, nullable=False)
    sign_count = Column(Integer, default=0)
    transports = Column(String(200), default="")
    device_name = Column(String(120), default="Este aparelho")
    rp_id = Column(String(255), index=True, default="")
    pw_fingerprint = Column(String(64), default="")
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    last_used_at = Column(DateTime(timezone=True), nullable=True)
    revoked_at = Column(DateTime(timezone=True), nullable=True)


class Cert(Base):
    __tablename__ = "certificates"
    id = Column(Integer, primary_key=True)
    serial = Column(String(40), unique=True, index=True)
    company_id = Column(Integer, index=True, default=0)
    titular = Column(String(200)); empresa = Column(String(200), default="")
    documento = Column(String(30), default=""); email = Column(String(160), default="")
    finalidade = Column(String(200), default=""); tipo = Column(String(40), default="pessoal")
    algoritmo = Column(String(20), default="RSA3072")
    cert_pem = Column(Text); key_enc = Column(Text, nullable=True)  # só se gerada aqui
    fingerprint = Column(String(80))
    not_before = Column(DateTime(timezone=True)); not_after = Column(DateTime(timezone=True))
    status = Column(String(20), default="ativo")  # ativo|revogado
    revoked_at = Column(DateTime(timezone=True), nullable=True)
    revoke_reason = Column(String(200), default="")
    created_by = Column(String(120), default="")
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class IssueRequest(Base):
    __tablename__ = "issue_requests"
    id = Column(Integer, primary_key=True)
    company_id = Column(Integer, index=True, default=0)
    payload = Column(Text); status = Column(String(20), default="pendente")
    requested_by = Column(String(120)); decided_by = Column(String(120), default="")
    serial = Column(String(40), default="")
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class SignatureRec(Base):
    __tablename__ = "signatures"
    id = Column(Integer, primary_key=True)
    code = Column(String(40), unique=True, index=True)
    company_id = Column(Integer, index=True, default=0)
    filename = Column(String(240)); doc_sha256 = Column(String(80))
    signature_b64 = Column(Text); cert_serial = Column(String(40))
    signer = Column(String(200)); consent = Column(Text, default="")
    signed_pdf_enc = Column(Text, nullable=True)  # PDF assinado cifrado p/ baixar depois
    biometric_method = Column(String(80), default="")  # digital/rosto do aparelho
    biometric_at = Column(DateTime(timezone=True), nullable=True)
    biometric_credential = Column(String(80), default="")  # resumo da credencial, sem foto
    signed_by = Column(String(120))
    signed_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class Audit(Base):
    __tablename__ = "audit_log"
    id = Column(Integer, primary_key=True)
    at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    username = Column(String(120)); action = Column(String(300))


class Setting(Base):
    __tablename__ = "settings"
    id = Column(Integer, primary_key=True)
    key = Column(String(80), unique=True); value = Column(Text)


class ApiKey(Base):
    __tablename__ = "api_keys"
    id = Column(Integer, primary_key=True)
    company_id = Column(Integer, index=True, default=0)
    nome = Column(String(120)); key_hash = Column(String(80), unique=True)
    prefix = Column(String(20)); active = Column(Integer, default=1)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class Subscription(Base):
    __tablename__ = "subscriptions"
    id = Column(Integer, primary_key=True)
    company_id = Column(Integer, index=True); plano = Column(String(30))
    valor = Column(Float); status = Column(String(30), default="pendente")
    mp_payment_id = Column(String(80), default="")
    reseller_id = Column(Integer, default=0, index=True)
    comissao_pct = Column(Float, default=0); comissao_valor = Column(Float, default=0)
    comissao_status = Column(String(30), default="")  # pendente|a_receber|recebida|cancelada|estornada
    paid_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class Reseller(Base):
    __tablename__ = "resellers"
    id = Column(Integer, primary_key=True)
    nome = Column(String(160)); email = Column(String(160), default="")
    whatsapp = Column(String(30), default=""); comissao_pct = Column(Float, default=10)
    code = Column(String(80), default="", index=True)
    documento = Column(String(30), default=""); pix_key = Column(String(160), default="")
    active = Column(Integer, default=1)
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class ClientIdea(Base):
    """MINHA IDEIA!: pedido do cliente dentro do sistema.

    Status: pendente (aguardando o administrador Renilson autorizar),
    feita (Rafael já executou na conta individual do cliente),
    aprovada/recusada (decisão do administrador).
    """
    __tablename__ = "client_ideas"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, index=True, nullable=False)
    company_id = Column(Integer, index=True, default=0)
    username = Column(String(160), default="")
    nome = Column(String(160), default="")
    empresa = Column(String(160), default="")
    email = Column(String(160), default="")
    whatsapp = Column(String(30), default="")
    texto = Column(Text, nullable=False)
    status = Column(String(20), default="pendente")
    resolucao = Column(Text, default="")  # o que foi feito / por que aguarda
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))
    decided_at = Column(DateTime(timezone=True), nullable=True)
    decided_by = Column(String(80), default="")


class ClientChatMessage(Base):
    """Conversa MINHA IDEIA!: cliente, Rafael (automático) e administrador."""
    __tablename__ = "client_chat_messages"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, index=True, nullable=False)
    company_id = Column(Integer, index=True, default=0)
    idea_id = Column(Integer, index=True, nullable=True)
    sender = Column(String(20), default="cliente")  # cliente|rafael|admin
    texto = Column(Text, nullable=False)
    tipo = Column(String(20), default="duvida")  # duvida|ideia|resposta|reparo
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


class ClientChatAttachment(Base):
    """Foto/print do chat MINHA IDEIA!: guardado no banco, isolado por
    cliente/empresa. Só o dono da conversa e o administrador veem."""
    __tablename__ = "client_chat_attachments"
    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, index=True, nullable=False)
    company_id = Column(Integer, index=True, default=0)
    message_id = Column(Integer, index=True, nullable=True)
    idea_id = Column(Integer, index=True, nullable=True)
    filename = Column(String(160), default="foto-print.jpg")
    content_type = Column(String(40), default="image/jpeg")
    size = Column(Integer, default=0)
    width = Column(Integer, default=0)
    height = Column(Integer, default=0)
    data = Column(LargeBinary, nullable=False)
    ocr_text = Column(Text, default="")
    created_at = Column(DateTime(timezone=True), default=lambda: datetime.now(timezone.utc))


def now():
    return datetime.now(timezone.utc)


def aware(dt):
    return dt.replace(tzinfo=timezone.utc) if dt and dt.tzinfo is None else dt


TZ_BR = ZoneInfo("America/Fortaleza")


def fmt_dt(dt, seconds=False):
    """Data/hora no horário de Fortaleza (o banco guarda em UTC)."""
    if not dt:
        return ""
    return aware(dt).astimezone(TZ_BR).strftime(
        "%d/%m/%Y %H:%M:%S" if seconds else "%d/%m/%Y %H:%M")


def hash_pw(pw):
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", pw.encode(), salt, 240_000)
    return f"pbkdf2${base64.b64encode(salt).decode()}${base64.b64encode(dk).decode()}"


def check_pw(pw, stored):
    try:
        _, salt, dk = stored.split("$")
        calc = hashlib.pbkdf2_hmac("sha256", pw.encode(), base64.b64decode(salt), 240_000)
        return hmac.compare_digest(base64.b64encode(calc).decode(), dk)
    except Exception:
        return False


def make_token(user):
    payload = {"u": user.username, "exp": int(time.time()) + 30 * 24 * 3600}
    body = base64.urlsafe_b64encode(json.dumps(payload).encode()).decode().rstrip("=")
    sig = hmac.new(SECRET.encode(), body.encode(), hashlib.sha256).hexdigest()
    return f"{body}.{sig}"


def enc(text):
    return FERNET.encrypt(text.encode()).decode() if text else None


def dec(text):
    return FERNET.decrypt(text.encode()).decode() if text else None


def audit(db, user, action):
    db.add(Audit(username=user, action=action[:300]))


def get_setting(db, key):
    row = db.query(Setting).filter_by(key=key).first()
    return row.value if row else None


def set_setting(db, key, value):
    row = db.query(Setting).filter_by(key=key).first()
    if row:
        row.value = value
    else:
        db.add(Setting(key=key, value=value))


def _setting_ok(db, key):
    """True só se o valor salvo existe e abre com a chave atual (sem expor)."""
    raw = get_setting(db, key)
    if not raw:
        return False
    try:
        return bool((dec(raw) or "").strip())
    except Exception:
        return False


def mp_status(db):
    token = _setting_ok(db, "mp_token_enc")
    secret = _setting_ok(db, "mp_webhook_secret_enc")
    return {"mp_conectado": token, "mp_token_salvo": token,
            "mp_webhook_secret_salva": secret,
            "mp_status_texto": ("✅ Mercado Pago conectado — Access Token salvo"
                                + (" e chave secreta do webhook salva." if secret else
                                   ". Falta só a chave secreta do webhook (opcional, reforça a segurança).")
                                if token else
                                "⚠️ Não conectado — cole o Access Token da sua conta Mercado Pago abaixo.")}


# ---------------------------------------------------------------- PKI
def _name(cn, org="IDEIA TECNOLOGIA", ou="PKI Privada IDEIA CERT DIGITAL"):
    return x509.Name([
        x509.NameAttribute(NameOID.COUNTRY_NAME, "BR"),
        x509.NameAttribute(NameOID.ORGANIZATION_NAME, org),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, ou),
        x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _ca_cert(subject, issuer, pub, issuer_key, days, path_len):
    b = (x509.CertificateBuilder().subject_name(subject).issuer_name(issuer)
         .public_key(pub).serial_number(secrets.randbits(63) + 1)
         .not_valid_before(now() - timedelta(minutes=5))
         .not_valid_after(now() + timedelta(days=days))
         .add_extension(x509.BasicConstraints(True, path_len), True)
         .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(pub), False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), False)
         .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.OCSP_SIGNING]), False))
    return b.sign(issuer_key, hashes.SHA256())


def ensure_ca(db):
    """Cria raiz + intermediária privadas na primeira subida (chaves cifradas)."""
    if get_setting(db, "inter_cert"):
        return
    root_key = rsa.generate_private_key(65537, 4096)
    root_name = _name("IDEIA CERT DIGITAL Raiz Privada")
    root = _ca_cert(root_name, root_name, root_key.public_key(), root_key, 3650, 1)
    inter_key = rsa.generate_private_key(65537, 3072)
    inter = _ca_cert(_name("IDEIA CERT DIGITAL Emissora Privada"), root_name,
                     inter_key.public_key(), root_key, 1825, 0)
    pem = lambda c: c.public_bytes(serialization.Encoding.PEM).decode()
    kpem = lambda k: k.private_bytes(serialization.Encoding.PEM,
                                     serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption()).decode()
    set_setting(db, "root_cert", pem(root)); set_setting(db, "root_key_enc", enc(kpem(root_key)))
    set_setting(db, "inter_cert", pem(inter)); set_setting(db, "inter_key_enc", enc(kpem(inter_key)))
    audit(db, "sistema", "AC raiz e intermediária privadas criadas")
    db.commit()


def load_ca(db):
    inter = x509.load_pem_x509_certificate(get_setting(db, "inter_cert").encode())
    key = serialization.load_pem_private_key(dec(get_setting(db, "inter_key_enc")).encode(), None)
    root = x509.load_pem_x509_certificate(get_setting(db, "root_cert").encode())
    return root, inter, key


EKU = {"pessoal": [ExtendedKeyUsageOID.CLIENT_AUTH, ExtendedKeyUsageOID.EMAIL_PROTECTION],
       "empresarial": [ExtendedKeyUsageOID.CLIENT_AUTH, ExtendedKeyUsageOID.EMAIL_PROTECTION],
       "servidor": [ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH],
       "autenticacao": [ExtendedKeyUsageOID.CLIENT_AUTH],
       "assinatura": [ExtendedKeyUsageOID.EMAIL_PROTECTION, ExtendedKeyUsageOID.CODE_SIGNING]}


def issue_cert(db, data, created_by):
    """Emite X.509 real: chave gerada aqui (RSA3072/ECDSA P-256) ou via CSR."""
    _, inter, inter_key = load_ca(db)
    csr_pem = (data.get("csr_pem") or "").strip()
    key = None
    if csr_pem:
        try:
            csr = x509.load_pem_x509_csr(csr_pem.encode())
        except Exception:
            raise HTTPException(400, "CSR inválido. Cole o CSR em formato PEM.")
        if not csr.is_signature_valid:
            raise HTTPException(400, "Assinatura do CSR inválida.")
        pub = csr.public_key()
        alg = "ECDSA-P256" if isinstance(pub, ec.EllipticCurvePublicKey) else f"RSA{pub.key_size}"
    else:
        alg = data.get("algoritmo") or "RSA3072"
        key = (ec.generate_private_key(ec.SECP256R1()) if alg.startswith("ECDSA")
               else rsa.generate_private_key(65537, 3072))
        pub = key.public_key()
    titular = (data.get("titular") or "").strip()
    if not titular:
        raise HTTPException(400, "Informe o nome do titular.")
    empresa = (data.get("empresa") or "").strip()
    attrs = [x509.NameAttribute(NameOID.COUNTRY_NAME, "BR"),
             x509.NameAttribute(NameOID.COMMON_NAME, titular),
             x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME,
                                "Certificado Privado IDEIA - NAO ICP-Brasil")]
    if empresa:
        attrs.append(x509.NameAttribute(NameOID.ORGANIZATION_NAME, empresa))
    if data.get("documento"):
        attrs.append(x509.NameAttribute(NameOID.SERIAL_NUMBER, re.sub(r"\D", "", data["documento"])))
    if data.get("email"):
        attrs.append(x509.NameAttribute(NameOID.EMAIL_ADDRESS, data["email"].strip()))
    days = max(30, min(int(data.get("validade_dias") or 365), 1095))
    serial = secrets.randbits(63) + 1
    san = []
    if data.get("email"):
        san.append(x509.RFC822Name(data["email"].strip()))
    if data.get("dominio"):
        san.append(x509.DNSName(data["dominio"].strip()))
    is_rsa = isinstance(pub, rsa.RSAPublicKey)
    b = (x509.CertificateBuilder().subject_name(x509.Name(attrs)).issuer_name(inter.subject)
         .public_key(pub).serial_number(serial)
         .not_valid_before(now() - timedelta(minutes=5))
         .not_valid_after(now() + timedelta(days=days))
         .add_extension(x509.BasicConstraints(False, None), True)
         .add_extension(x509.KeyUsage(True, False, is_rsa, False, False, False, False, False, False), True)
         .add_extension(x509.ExtendedKeyUsage(EKU.get(data.get("tipo") or "pessoal", EKU["pessoal"])), False)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(pub), False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(inter.public_key()), False)
         .add_extension(x509.CRLDistributionPoints([x509.DistributionPoint(
             [x509.UniformResourceIdentifier(f"{PUBLIC_URL}/pki/crl.pem")], None, None, None)]), False)
         .add_extension(x509.AuthorityInformationAccess([x509.AccessDescription(
             x509.OID_OCSP, x509.UniformResourceIdentifier(f"{PUBLIC_URL}/ocsp"))]), False)
         .add_extension(x509.CertificatePolicies([x509.PolicyInformation(
             x509.ObjectIdentifier("1.3.6.1.4.1.59999.1.1"),
             [x509.UserNotice(None, AVISO)])]), False))
    if san:
        b = b.add_extension(x509.SubjectAlternativeName(san), False)
    cert = b.sign(inter_key, hashes.SHA256())
    row = Cert(serial=format(serial, "X"), company_id=int(data.get("company_id") or 0),
               titular=titular, empresa=empresa, documento=data.get("documento") or "",
               email=data.get("email") or "", finalidade=data.get("finalidade") or "",
               tipo=data.get("tipo") or "pessoal", algoritmo=alg,
               cert_pem=cert.public_bytes(serialization.Encoding.PEM).decode(),
               key_enc=enc(key.private_bytes(serialization.Encoding.PEM,
                           serialization.PrivateFormat.PKCS8,
                           serialization.NoEncryption()).decode()) if key else None,
               fingerprint=cert.fingerprint(hashes.SHA256()).hex().upper(),
               not_before=cert.not_valid_before_utc, not_after=cert.not_valid_after_utc,
               created_by=created_by)
    db.add(row); db.flush()
    audit(db, created_by, f"Certificado privado emitido serial {row.serial} para {titular}")
    return row


def cert_status(row):
    if row.status == "revogado":
        return "revogado"
    if aware(row.not_after) < now():
        return "vencido"
    if aware(row.not_after) < now() + timedelta(days=30):
        return "a_vencer"
    return "ativo"


def cert_json(row):
    return {"serial": row.serial, "titular": row.titular, "empresa": row.empresa,
            "documento": row.documento, "email": row.email, "tipo": row.tipo,
            "algoritmo": row.algoritmo, "finalidade": row.finalidade,
            "status": cert_status(row), "fingerprint": row.fingerprint,
            "valido_de": aware(row.not_before).strftime("%d/%m/%Y"),
            "valido_ate": aware(row.not_after).strftime("%d/%m/%Y"),
            "company_id": row.company_id, "tem_chave_servidor": bool(row.key_enc),
            "aviso": AVISO}


def build_crl(db):
    _, inter, inter_key = load_ca(db)
    b = (x509.CertificateRevocationListBuilder().issuer_name(inter.subject)
         .last_update(now()).next_update(now() + timedelta(days=7)))
    for row in db.query(Cert).filter_by(status="revogado").all():
        rb = (x509.RevokedCertificateBuilder().serial_number(int(row.serial, 16))
              .revocation_date(aware(row.revoked_at) or now()))
        b = b.add_revoked_certificate(rb.build())
    return b.sign(inter_key, hashes.SHA256())


# ---------------------------------------------------------------- revenda
def _slug(texto):
    t = unicodedata.normalize("NFKD", texto or "").encode("ascii", "ignore").decode().lower()
    return re.sub(r"[^a-z0-9]+", "-", t).strip("-")[:32] or "parceiro"


def _novo_codigo_revenda(db, nome):
    base = _slug(nome)
    for _ in range(50):
        code = f"{base}-{secrets.token_hex(3)}"
        if not db.query(Reseller).filter_by(code=code).first():
            return code
    return f"{base}-{secrets.token_hex(6)}"


def _link_revenda(code):
    return f"{PUBLIC_URL}/revenda/{code}"


def _reseller_json(db, r):
    subs = db.query(Subscription).filter_by(reseller_id=r.id).all()
    aprovadas = [x for x in subs if x.status == "aprovada"]
    return {"id": r.id, "nome": r.nome, "email": r.email, "whatsapp": r.whatsapp,
            "documento": r.documento or "", "pix_key": r.pix_key or "",
            "comissao_pct": r.comissao_pct, "code": r.code, "link": _link_revenda(r.code),
            "ativo": bool(r.active),
            "indicados": db.query(Company).filter_by(reseller_id=r.id).count(),
            "vendas_aprovadas": len(aprovadas),
            "comissao_a_receber": round(sum(x.comissao_valor or 0 for x in subs
                                            if x.comissao_status == "a_receber"), 2),
            "comissao_recebida": round(sum(x.comissao_valor or 0 for x in subs
                                           if x.comissao_status == "recebida"), 2)}


def _comissao_json(db, sub):
    r = db.query(Reseller).get(sub.reseller_id) if sub.reseller_id else None
    comp = db.query(Company).get(sub.company_id)
    return {"id": sub.id, "parceiro": r.nome if r else "", "parceiro_id": sub.reseller_id,
            "cliente": comp.nome if comp else "", "plano": sub.plano, "valor": sub.valor,
            "comissao_pct": sub.comissao_pct, "comissao_valor": sub.comissao_valor,
            "comissao_status": sub.comissao_status, "status": sub.status,
            "data": aware(sub.paid_at or sub.created_at).strftime("%d/%m/%Y") if (sub.paid_at or sub.created_at) else ""}


def _nova_assinatura(db, comp, plano):
    """Assinatura pendente; se o cliente veio de parceiro, comissão fica registrada."""
    pct = valor_comissao = 0.0
    if comp.reseller_id:
        r = db.query(Reseller).get(comp.reseller_id)
        if r and r.active:
            pct = float(r.comissao_pct or 0)
            valor_comissao = round(PLANOS[plano]["preco"] * pct / 100, 2)
    sub = Subscription(company_id=comp.id, plano=plano, valor=PLANOS[plano]["preco"],
                       reseller_id=comp.reseller_id or 0, comissao_pct=pct,
                       comissao_valor=valor_comissao,
                       comissao_status="pendente" if valor_comissao else "")
    db.add(sub); db.flush()
    return sub


def _mp_preferencia(db, comp, sub):
    """Cria cobrança Mercado Pago; devolve link ou None se token não conectado."""
    token = dec(get_setting(db, "mp_token_enc") or "")
    if not token:
        return None
    pref = {"items": [{"title": f"IDEIA CERT DIGITAL — Plano {PLANOS[sub.plano]['nome']} (30 dias)",
                       "quantity": 1, "unit_price": PLANOS[sub.plano]["preco"], "currency_id": "BRL"}],
            "external_reference": f"cert-sub-{sub.id}",
            "notification_url": f"{PUBLIC_URL}/webhooks/mercadopago",
            "payer": {"email": comp.email, "name": comp.nome},
            "back_urls": {"success": f"{PUBLIC_URL}/?pagamento=sucesso",
                          "failure": f"{PUBLIC_URL}/?pagamento=falha",
                          "pending": f"{PUBLIC_URL}/?pagamento=pendente"},
            "auto_return": "approved"}
    req = urllib.request.Request("https://api.mercadopago.com/checkout/preferences",
                                 data=json.dumps(pref).encode(),
                                 headers={"Authorization": f"Bearer {token}", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = json.loads(resp.read())
    return data.get("init_point")


# ---------------------------------------------------------------- app
app = FastAPI(title="IDEIA CERT DIGITAL", version=VERSAO, docs_url=None, redoc_url=None, openapi_url=None)
login_fails = defaultdict(list)


@app.middleware("http")
async def headers(request, call_next):
    r = await call_next(request)
    r.headers["X-Content-Type-Options"] = "nosniff"
    r.headers["X-Frame-Options"] = "DENY"
    r.headers["Referrer-Policy"] = "no-referrer"
    r.headers["Cache-Control"] = "no-store"
    return r


def init_db():
    if DB_URL.startswith("postgresql"):
        with engine.begin() as c:
            from sqlalchemy import text
            c.execute(text(f'CREATE SCHEMA IF NOT EXISTS "{DB_SCHEMA}"'))
    Base.metadata.create_all(engine)
    # migrações leves em bancos já existentes (PDF assinado + revenda/comissão)
    from sqlalchemy import inspect as _inspect, text as _text
    _novas = {"signatures": {"signed_pdf_enc": "TEXT",
                             "biometric_method": "VARCHAR(80) DEFAULT ''",
                             "biometric_at": "TIMESTAMP",
                             "biometric_credential": "VARCHAR(80) DEFAULT ''"},
              "companies": {"reseller_id": "INTEGER DEFAULT 0"},
              "users": {"theme": "VARCHAR(20) DEFAULT 'padrao'"},
              "client_chat_attachments": {"ocr_text": "TEXT DEFAULT ''"},
              "resellers": {"code": "VARCHAR(80) DEFAULT ''", "documento": "VARCHAR(30) DEFAULT ''",
                            "pix_key": "VARCHAR(160) DEFAULT ''", "created_at": "TIMESTAMP"},
              "subscriptions": {"reseller_id": "INTEGER DEFAULT 0", "comissao_pct": "FLOAT DEFAULT 0",
                                "comissao_valor": "FLOAT DEFAULT 0",
                                "comissao_status": "VARCHAR(30) DEFAULT ''", "paid_at": "TIMESTAMP"}}
    for _tab, _cols_novas in _novas.items():
        _cols = {c["name"] for c in _inspect(engine).get_columns(_tab)}
        for _col, _tipo in _cols_novas.items():
            if _col not in _cols:
                with engine.begin() as _c:
                    _c.execute(_text(f"ALTER TABLE {_tab} ADD COLUMN {_col} {_tipo}"))
    db = Session()
    try:
        ensure_ca(db)
        for _r in db.query(Reseller).all():  # parceiros antigos ganham link
            if not _r.code:
                _r.code = _novo_codigo_revenda(db, _r.nome)
        db.commit()
        admin_user = os.environ.get("ADMIN_USER", "admin@ideia.local")
        if not db.query(User).filter_by(username=admin_user).first():
            db.add(User(username=admin_user, nome="Renilson Torres", role="plataforma",
                        password_hash=hash_pw(os.environ.get("ADMIN_PASSWORD", "admin123"))))
            db.commit()
    finally:
        db.close()


@app.on_event("startup")
def startup():
    init_db()


def current_user(authorization):
    if not authorization or not authorization.startswith("Bearer "):
        raise HTTPException(401, "Faça login para continuar.")
    body, _, sig = authorization[7:].partition(".")
    if not hmac.compare_digest(hmac.new(SECRET.encode(), body.encode(), hashlib.sha256).hexdigest(), sig):
        raise HTTPException(401, "Sessão inválida. Faça login de novo.")
    payload = json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))
    if payload["exp"] < time.time():
        raise HTTPException(401, "Sua sessão expirou e nada foi salvo agora. Faça login de novo e toque Salvar outra vez — o que já estava salvo continua salvo.")
    db = Session()
    user = db.query(User).filter_by(username=payload["u"], active=1).first()
    if not user:
        db.close(); raise HTTPException(401, "Usuário não encontrado ou desativado.")
    if user.company_id:
        comp = db.query(Company).get(user.company_id)
        if comp is not None and not comp.active:
            db.close(); raise HTTPException(403, "Conta bloqueada pelo administrador. Fale com a IDEIA TECNOLOGIA.")
    return db, user


def scope_company(user, requested=None):
    """Plataforma vê tudo (ou a empresa pedida); cliente só a própria."""
    if user.role == "plataforma":
        return int(requested) if requested not in (None, "", "todas") else None
    return user.company_id


def company_active(db, company_id):
    if not company_id:
        return True
    c = db.query(Company).get(company_id)
    if not c or not c.active:
        return False
    return bool((c.paid_until and aware(c.paid_until) > now()) or
                (c.trial_expires_at and aware(c.trial_expires_at) > now()))


class LoginIn(BaseModel):
    username: str; password: str; mfa_code: str = ""


def totp(secret_b32, at=None):
    key = base64.b32decode(secret_b32)
    counter = int((at or time.time()) // 30)
    digest = hmac.new(key, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = digest[-1] & 0x0F
    return f"{(struct.unpack('>I', digest[o:o+4])[0] & 0x7fffffff) % 1000000:06d}"


@app.post("/api/login")
def login(data: LoginIn, request: Request):
    ip = request.client.host if request.client else "?"
    fails = [t for t in login_fails[ip] if time.time() - t < 900]
    login_fails[ip] = fails
    if len(fails) >= 8:
        raise HTTPException(429, "Muitas tentativas. Aguarde 15 minutos.")
    db = Session()
    user = db.query(User).filter_by(username=data.username.strip().lower(), active=1).first()
    if not user or not check_pw(data.password, user.password_hash):
        login_fails[ip].append(time.time()); db.close()
        raise HTTPException(401, "Usuário ou senha incorretos.")
    if user.company_id:
        comp = db.query(Company).get(user.company_id)
        if comp is not None and not comp.active:
            db.close(); raise HTTPException(403, "Conta bloqueada pelo administrador. Fale com a IDEIA TECNOLOGIA.")
    if user.mfa_secret_enc:
        secret = dec(user.mfa_secret_enc)
        if data.mfa_code not in {totp(secret, time.time() + d) for d in (-30, 0, 30)}:
            db.close(); raise HTTPException(401, "Informe o código de verificação em duas etapas (6 números).")
    audit(db, user.username, "Login"); db.commit()
    out = {"token": make_token(user), "nome": user.nome, "role": user.role,
           "company_id": user.company_id, "versao": VERSAO}
    db.close(); return out


class CadastroIn(BaseModel):
    nome: str; empresa: str = ""; documento: str = ""; email: str; whatsapp: str = ""
    password: str; password2: str; plano: str = "essencial"; aceite: bool = False


def _doc_valido(doc: str):
    """CPF (11) ou CNPJ (14) com dígitos verificadores; devolve formatado ou None."""
    d = re.sub(r"\D", "", doc or "")
    if len(d) == 11 and len(set(d)) > 1:
        for i in (9, 10):
            soma = sum(int(d[j]) * (i + 1 - j) for j in range(i))
            if (soma * 10) % 11 % 10 != int(d[i]):
                return None
        return f"{d[:3]}.{d[3:6]}.{d[6:9]}-{d[9:]}"
    if len(d) == 14 and len(set(d)) > 1:
        for i, pesos in ((12, [5,4,3,2,9,8,7,6,5,4,3,2]), (13, [6,5,4,3,2,9,8,7,6,5,4,3,2])):
            soma = sum(int(d[j]) * pesos[j] for j in range(i))
            resto = soma % 11
            if (0 if resto < 2 else 11 - resto) != int(d[i]):
                return None
        return f"{d[:2]}.{d[2:5]}.{d[5:8]}/{d[8:12]}-{d[12:]}"
    return None


def _whats_br(w: str):
    """WhatsApp padrão Brasil: (DDD) 9XXXX-XXXX ou fixo (DDD) XXXX-XXXX."""
    d = re.sub(r"\D", "", w or "")
    if d.startswith("55") and len(d) > 11:
        d = d[2:]
    if len(d) == 11 and d[2] == "9" and 11 <= int(d[:2]) <= 99:
        return f"({d[:2]}) {d[2:7]}-{d[7:]}"
    if len(d) == 10 and d[2] in "2345" and 11 <= int(d[:2]) <= 99:
        return f"({d[:2]}) {d[2:6]}-{d[6:]}"
    return None


def _validar_cadastro(data: CadastroIn):
    nome = " ".join((data.nome or "").split())
    if len(nome.split()) < 2:
        raise HTTPException(400, "Informe seu nome completo (nome e sobrenome).")
    documento = _doc_valido(data.documento)
    if not documento:
        raise HTTPException(400, "Informe um CPF ou CNPJ válido.")
    whatsapp = _whats_br(data.whatsapp)
    if not whatsapp:
        raise HTTPException(400, "Informe o WhatsApp no padrão Brasil: (DDD) 99999-9999.")
    if not data.aceite:
        raise HTTPException(400, "Para continuar, aceite os termos e a privacidade (LGPD).")
    if data.password != data.password2:
        raise HTTPException(400, "As senhas não conferem. Digite a mesma senha nos dois campos.")
    if len(data.password) < 10 or not re.search(r"[A-Za-z]", data.password) or not re.search(r"\d", data.password):
        raise HTTPException(400, "Senha com pelo menos 10 caracteres, letras e números.")
    email = data.email.strip().lower()
    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]{2,}", email):
        raise HTTPException(400, "Informe um e-mail válido — ele será seu login.")
    plano = data.plano if data.plano in PLANOS else "essencial"
    return nome, documento, whatsapp, email, plano


def _criar_conta_cliente(db, data: CadastroIn, trial_dias=7, reseller_id=0):
    nome, documento, whatsapp, email, plano = _validar_cadastro(data)
    if db.query(User).filter_by(username=email).first():
        raise HTTPException(400, "Este e-mail já tem conta. Faça login.")
    if db.query(Company).filter_by(documento=documento).first():
        raise HTTPException(400, "Este CPF/CNPJ já tem cadastro. Faça login ou fale com a IDEIA TECNOLOGIA.")
    comp = Company(nome=(data.empresa.strip() or nome), documento=documento, email=email,
                   whatsapp=whatsapp, plano=plano, reseller_id=reseller_id or 0,
                   trial_expires_at=(now() + timedelta(days=trial_dias)) if trial_dias else None)
    db.add(comp); db.flush()
    user = User(username=email, nome=nome, role="admin", company_id=comp.id,
                password_hash=hash_pw(data.password))
    db.add(user); db.flush()
    return comp, user


@app.post("/api/cadastro-teste")
def cadastro(data: CadastroIn):
    db = Session()
    try:
        comp, user = _criar_conta_cliente(db, data, trial_dias=7)
    except HTTPException:
        db.close(); raise
    audit(db, user.username, f"Conta de teste 7 dias criada ({comp.nome})"); db.commit()
    out = {"token": make_token(user), "nome": user.nome, "role": "admin", "company_id": comp.id}
    db.close(); return out


# ---------------------------------------------------------------- link de revenda
publico_fails = defaultdict(list)


@app.get("/api-public/revenda/{code}")
def revenda_publica(code: str):
    db = Session()
    r = db.query(Reseller).filter_by(code=(code or "").strip().lower(), active=1).first()
    if not r:
        db.close(); raise HTTPException(404, "Link de revenda não encontrado ou desativado. Peça um link novo ao parceiro.")
    out = {"parceiro": r.nome, "code": r.code, "planos": PLANOS, "aviso": AVISO,
           "mp_conectado": bool(get_setting(db, "mp_token_enc")),
           "mensagem": "Preencha seus dados, crie login e senha e pague pelo Mercado Pago. "
                       "Após a confirmação do pagamento, a plataforma libera automático por 30 dias."}
    db.close(); return out


@app.post("/api-public/revenda/{code}/cadastro", status_code=201)
def revenda_cadastro(code: str, data: CadastroIn, request: Request):
    ip = request.client.host if request.client else "?"
    recentes = [t for t in publico_fails[ip] if time.time() - t < 3600]
    publico_fails[ip] = recentes
    if len(recentes) >= 10:
        raise HTTPException(429, "Muitas tentativas. Aguarde um pouco e tente de novo.")
    db = Session()
    r = db.query(Reseller).filter_by(code=(code or "").strip().lower(), active=1).first()
    if not r:
        db.close(); raise HTTPException(404, "Link de revenda não encontrado ou desativado. Peça um link novo ao parceiro.")
    try:
        # sem teste: conta nasce aguardando pagamento; libera só após aprovação
        comp, user = _criar_conta_cliente(db, data, trial_dias=0, reseller_id=r.id)
    except HTTPException:
        publico_fails[ip].append(time.time()); db.close(); raise
    sub = _nova_assinatura(db, comp, comp.plano)
    audit(db, user.username, f"Cadastro pelo link de revenda de {r.nome} ({comp.nome}) — aguardando pagamento")
    db.commit()
    link, erro = None, ""
    try:
        link = _mp_preferencia(db, comp, sub)
    except Exception as e:
        erro = f"Conta criada, mas o Mercado Pago recusou gerar a cobrança agora ({e}). Entre com seu login e pague em Meu plano."
    out = {"ok": True, "login": user.username, "empresa": comp.nome, "plano": comp.plano,
           "valor": PLANOS[comp.plano]["preco"], "parceiro": r.nome,
           "link_pagamento": link, "mp_conectado": bool(link),
           "mensagem": ("Dados recebidos! Agora pague pelo Mercado Pago (Pix, cartão ou boleto). "
                        "Após a confirmação, entre com seu e-mail e a senha que você criou: "
                        "a plataforma libera automático por 30 dias." if link else
                        erro or "Conta criada com seu login e senha, aguardando pagamento. O pagamento ainda "
                                "não está conectado pelo administrador: entre no sistema e, em Meu plano, "
                                "pague assim que o Mercado Pago for conectado. Nada foi cobrado ainda.")}
    db.close(); return out


class RevendedorIn(BaseModel):
    nome: str; email: str = ""; whatsapp: str = ""; documento: str = ""
    pix_key: str = ""; comissao_pct: float = 10


@app.get("/api/revendedores")
def listar_revendedores(authorization: str = Header(default="")):
    db, user = current_user(authorization)
    if user.role != "plataforma":
        db.close(); raise HTTPException(403, "Revendedores são da plataforma IDEIA.")
    out = [_reseller_json(db, r) for r in db.query(Reseller).order_by(Reseller.id.desc()).all()]
    db.close(); return out


@app.post("/api/revendedores", status_code=201)
def criar_revendedor(data: RevendedorIn, authorization: str = Header(default="")):
    db, user = current_user(authorization)
    if user.role != "plataforma":
        db.close(); raise HTTPException(403, "Só o administrador cria parceiro de revenda.")
    nome = " ".join((data.nome or "").split())
    if len(nome.split()) < 2:
        db.close(); raise HTTPException(400, "Informe o nome completo do parceiro.")
    email = (data.email or "").strip().lower()
    if email and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]{2,}", email):
        db.close(); raise HTTPException(400, "Informe um e-mail válido do parceiro.")
    whatsapp = _whats_br(data.whatsapp) if data.whatsapp else ""
    if data.whatsapp and not whatsapp:
        db.close(); raise HTTPException(400, "WhatsApp do parceiro no padrão Brasil: (DDD) 99999-9999.")
    documento = _doc_valido(data.documento) if data.documento else ""
    if data.documento and not documento:
        db.close(); raise HTTPException(400, "CPF ou CNPJ do parceiro inválido.")
    pct = float(data.comissao_pct or 0)
    if pct < 0 or pct > 50:
        db.close(); raise HTTPException(400, "Comissão entre 0% e 50%.")
    if email and db.query(Reseller).filter_by(email=email).first():
        db.close(); raise HTTPException(400, "Este e-mail já é parceiro de revenda.")
    r = Reseller(nome=nome, email=email, whatsapp=whatsapp or "", documento=documento or "",
                 pix_key=(data.pix_key or "").strip(), comissao_pct=pct,
                 code=_novo_codigo_revenda(db, nome), active=1)
    db.add(r); db.flush()
    audit(db, user.username, f"Parceiro de revenda criado: {nome} ({pct:g}% de comissão)")
    db.commit(); out = _reseller_json(db, r); db.close(); return out


@app.post("/api/comissoes/{sid}/recebida")
def marcar_comissao_recebida(sid: int, authorization: str = Header(default="")):
    db, user = current_user(authorization)
    if user.role != "plataforma":
        db.close(); raise HTTPException(403, "Só o administrador marca comissão recebida.")
    sub = db.query(Subscription).get(sid)
    if not sub or sub.comissao_status != "a_receber":
        db.close(); raise HTTPException(400, "Comissão não está aguardando pagamento ao parceiro.")
    sub.comissao_status = "recebida"
    audit(db, user.username, f"Comissão de R$ {sub.comissao_valor:.2f} marcada recebida (assinatura #{sid})")
    db.commit(); out = _comissao_json(db, sub); db.close(); return out


@app.get("/api/me")
def me(authorization: str = Header(default="")):
    db, user = current_user(authorization)
    comp = db.query(Company).get(user.company_id) if user.company_id else None
    out = {"nome": user.nome, "username": user.username, "role": user.role,
           "company_id": user.company_id, "mfa": bool(user.mfa_secret_enc),
           "tema": getattr(user, "theme", None) or "padrao",
           "empresa": comp.nome if comp else "IDEIA TECNOLOGIA",
           "plano": comp.plano if comp else "plataforma",
           "teste_ate": aware(comp.trial_expires_at).strftime("%d/%m/%Y") if comp and comp.trial_expires_at else None,
           "pago_ate": aware(comp.paid_until).strftime("%d/%m/%Y") if comp and comp.paid_until else None,
           "ativo": company_active(db, user.company_id), "versao": VERSAO, "aviso": AVISO,
           "token": make_token(user)}  # renovação deslizante: sessão não cai no meio do cadastro
    db.close(); return out


@app.post("/api/mfa/setup")
def mfa_setup(authorization: str = Header(default="")):
    db, user = current_user(authorization)
    secret = base64.b32encode(secrets.token_bytes(20)).decode()
    user.mfa_secret_enc = enc(secret); audit(db, user.username, "MFA configurado"); db.commit(); db.close()
    return {"secret": secret, "otpauth": f"otpauth://totp/IDEIA%20CERT:{user.username}?secret={secret}&issuer=IDEIA%20CERT%20DIGITAL",
            "aviso": "Guarde a chave no aplicativo autenticador. A partir de agora o login pede o código."}


@app.get("/api/dashboard")
def dashboard(authorization: str = Header(default=""), company_id: str = ""):
    db, user = current_user(authorization)
    cid = scope_company(user, company_id)
    q = db.query(Cert)
    if cid is not None:
        q = q.filter_by(company_id=cid)
    certs = q.all()
    st = [cert_status(c) for c in certs]
    month = now().replace(day=1)
    emitidos_mes = sum(1 for c in certs if aware(c.created_at) >= month)
    subs = db.query(Subscription).filter_by(status="aprovada").all()
    if cid is not None:
        subs = [s for s in subs if s.company_id == cid]
    recentes = sorted(certs, key=lambda c: aware(c.created_at), reverse=True)[:8]
    out = {"ativos": st.count("ativo") + st.count("a_vencer"), "a_vencer": st.count("a_vencer"),
           "vencidos": st.count("vencido"), "revogados": st.count("revogado"),
           "emitidos_mes": emitidos_mes, "total": len(certs),
           "empresas": db.query(Company).count() if user.role == "plataforma" else 1,
           "faturamento": round(sum(s.valor for s in subs), 2),
           "assinaturas": db.query(SignatureRec).count() if cid is None else
                          db.query(SignatureRec).filter_by(company_id=cid).count(),
           "recentes": [cert_json(c) for c in recentes], "planos": PLANOS, "aviso": AVISO,
           **mp_status(db),
           "webhook_url": f"{PUBLIC_URL}/webhooks/mercadopago",
           "clientes": ([{"id": c.id, "nome": c.nome, "documento": c.documento, "email": c.email,
                          "whatsapp": c.whatsapp, "plano": c.plano, "bloqueado": not bool(c.active),
                          "teste_ate": aware(c.trial_expires_at).strftime("%d/%m/%Y") if c.trial_expires_at else None,
                          "pago_ate": aware(c.paid_until).strftime("%d/%m/%Y") if c.paid_until else None,
                          "certificados": db.query(Cert).filter_by(company_id=c.id).count()}
                         for c in db.query(Company).order_by(Company.id.desc()).limit(300).all()]
                        if user.role == "plataforma" else []),
           "revendedores": ([_reseller_json(db, r) for r in
                             db.query(Reseller).order_by(Reseller.id.desc()).all()]
                            if user.role == "plataforma" else []),
           "comissoes": ([_comissao_json(db, x) for x in
                          db.query(Subscription).filter(Subscription.reseller_id > 0)
                          .order_by(Subscription.id.desc()).limit(100).all()]
                         if user.role == "plataforma" else [])}
    db.close(); return out


@app.get("/api/certificados")
def listar_certs(authorization: str = Header(default=""), q: str = "", company_id: str = ""):
    db, user = current_user(authorization)
    cid = scope_company(user, company_id)
    query = db.query(Cert)
    if cid is not None:
        query = query.filter_by(company_id=cid)
    rows = query.order_by(Cert.id.desc()).limit(500).all()
    if q:
        ql = q.lower()
        rows = [r for r in rows if ql in (r.titular + r.empresa + r.serial + r.documento).lower()]
    out = [cert_json(r) for r in rows]; db.close(); return out


class IssueIn(BaseModel):
    titular: str; empresa: str = ""; documento: str = ""; email: str = ""
    finalidade: str = ""; tipo: str = "pessoal"; algoritmo: str = "RSA3072"
    validade_dias: int = 365; csr_pem: str = ""; dominio: str = ""; company_id: int = 0


@app.post("/api/certificados")
def emitir(data: IssueIn, authorization: str = Header(default="")):
    db, user = current_user(authorization)
    if user.role == "leitura":
        db.close(); raise HTTPException(403, "Seu perfil é somente leitura.")
    cid = scope_company(user, data.company_id)
    cid = 0 if cid is None else cid
    if not company_active(db, cid):
        db.close(); raise HTTPException(403, "Teste vencido ou plano inativo. Renove em Meu plano para emitir.")
    limite = PLANOS.get((db.query(Company).get(cid).plano if cid else "empresarial"), PLANOS["essencial"])["limite"]
    ativos = sum(1 for c in db.query(Cert).filter_by(company_id=cid).all()
                 if cert_status(c) in ("ativo", "a_vencer"))
    if cid and ativos >= limite:
        db.close(); raise HTTPException(403, f"Limite do plano atingido ({limite} certificados ativos). Faça upgrade.")
    payload = data.model_dump(); payload["company_id"] = cid
    if user.role == "operador":  # emissão mediante aprovação do administrador
        req = IssueRequest(company_id=cid, payload=json.dumps(payload), requested_by=user.username)
        db.add(req); audit(db, user.username, f"Solicitação de emissão para {data.titular}")
        db.commit(); rid = req.id; db.close()
        return {"pendente_aprovacao": True, "id": rid,
                "mensagem": "Solicitação enviada. Um administrador precisa aprovar a emissão."}
    row = issue_cert(db, payload, user.username); db.commit()
    out = cert_json(row); db.close(); return out


@app.get("/api/solicitacoes")
def solicitacoes(authorization: str = Header(default="")):
    db, user = current_user(authorization)
    q = db.query(IssueRequest)
    if user.role != "plataforma":
        q = q.filter_by(company_id=user.company_id)
    out = [{"id": r.id, "status": r.status, "solicitado_por": r.requested_by,
            "titular": json.loads(r.payload).get("titular", ""), "serial": r.serial,
            "data": aware(r.created_at).strftime("%d/%m/%Y %H:%M")}
           for r in q.order_by(IssueRequest.id.desc()).limit(100).all()]
    db.close(); return out


@app.post("/api/solicitacoes/{rid}/decidir")
def decidir(rid: int, body: dict, authorization: str = Header(default="")):
    db, user = current_user(authorization)
    if user.role not in ("plataforma", "admin"):
        db.close(); raise HTTPException(403, "Só administrador aprova emissão.")
    req = db.query(IssueRequest).get(rid)
    if not req or req.status != "pendente" or (user.role != "plataforma" and req.company_id != user.company_id):
        db.close(); raise HTTPException(404, "Solicitação não encontrada ou já decidida.")
    req.decided_by = user.username
    if body.get("aprovar"):
        row = issue_cert(db, json.loads(req.payload), user.username)
        req.status = "aprovada"; req.serial = row.serial
    else:
        req.status = "recusada"
    audit(db, user.username, f"Solicitação {rid} {req.status}"); db.commit()
    out = {"status": req.status, "serial": req.serial}; db.close(); return out


def get_cert_scoped(db, user, serial):
    row = db.query(Cert).filter_by(serial=serial.upper()).first()
    if not row or (user.role != "plataforma" and row.company_id != user.company_id):
        raise HTTPException(404, "Certificado não encontrado.")
    return row


@app.post("/api/certificados/{serial}/revogar")
def revogar(serial: str, body: dict, authorization: str = Header(default="")):
    db, user = current_user(authorization)
    if user.role not in ("plataforma", "admin"):
        db.close(); raise HTTPException(403, "Só administrador revoga certificado.")
    row = get_cert_scoped(db, user, serial)
    if row.status == "revogado":
        db.close(); raise HTTPException(400, "Certificado já revogado.")
    row.status = "revogado"; row.revoked_at = now(); row.revoke_reason = body.get("motivo", "")[:200]
    audit(db, user.username, f"Certificado {serial} revogado: {row.revoke_reason}"); db.commit(); db.close()
    return {"ok": True, "mensagem": "Revogado. CRL e OCSP já refletem a revogação."}


@app.post("/api/certificados/{serial}/renovar")
def renovar(serial: str, body: dict, authorization: str = Header(default="")):
    db, user = current_user(authorization)
    if user.role == "leitura":
        db.close(); raise HTTPException(403, "Seu perfil é somente leitura.")
    old = get_cert_scoped(db, user, serial)
    data = {"titular": old.titular, "empresa": old.empresa, "documento": old.documento,
            "email": old.email, "finalidade": old.finalidade, "tipo": old.tipo,
            "algoritmo": old.algoritmo, "company_id": old.company_id,
            "validade_dias": int(body.get("validade_dias") or 365),
            "csr_pem": body.get("csr_pem", "")}
    row = issue_cert(db, data, user.username)
    if body.get("revogar_anterior", True) and old.status != "revogado":
        old.status = "revogado"; old.revoked_at = now(); old.revoke_reason = "Renovado"
    audit(db, user.username, f"Certificado {serial} renovado -> {row.serial}"); db.commit()
    out = cert_json(row); db.close(); return out


@app.post("/api/certificados/{serial}/exportar")
def exportar(serial: str, body: dict, authorization: str = Header(default="")):
    db, user = current_user(authorization)
    row = get_cert_scoped(db, user, serial)
    fmt = (body.get("formato") or "pem").lower()
    cert = x509.load_pem_x509_certificate(row.cert_pem.encode())
    root, inter, _ = load_ca(db)
    if fmt == "pem":
        data, name = row.cert_pem.encode(), f"{serial}.pem"
    elif fmt == "cer":
        data, name = cert.public_bytes(serialization.Encoding.DER), f"{serial}.cer"
    elif fmt == "cadeia":
        data = (row.cert_pem + inter.public_bytes(serialization.Encoding.PEM).decode()
                + root.public_bytes(serialization.Encoding.PEM).decode()).encode()
        name = f"{serial}-cadeia.pem"
    elif fmt in ("pfx", "p12"):
        if not row.key_enc:
            db.close(); raise HTTPException(400, "Este certificado veio de CSR: a chave privada está no seu dispositivo, não exportamos PFX.")
        senha = body.get("senha") or ""
        if len(senha) < 8:
            db.close(); raise HTTPException(400, "Defina uma senha de exportação com pelo menos 8 caracteres.")
        key = serialization.load_pem_private_key(dec(row.key_enc).encode(), None)
        data = pkcs12.serialize_key_and_certificates(
            row.titular.encode(), key, cert, [inter, root],
            serialization.BestAvailableEncryption(senha.encode()))
        name = f"{serial}.{fmt}"
        audit(db, user.username, f"PFX exportado serial {serial}")
    else:
        db.close(); raise HTTPException(400, "Formato inválido. Use pem, cer, cadeia, pfx ou p12.")
    db.commit(); db.close()
    return {"filename": name, "conteudo_b64": base64.b64encode(data).decode(), "aviso": AVISO}


# ---------------------------------------------------------------- assinatura PDF
class SignIn(BaseModel):
    filename: str; pdf_b64: str; cert_serial: str; consentimento: str = ""
    challenge_id: str = ""; credential: dict | None = None


class SignBiometricIn(BaseModel):
    filename: str = Field(max_length=240); cert_serial: str = Field(max_length=40)
    pdf_sha256: str = Field(max_length=64)


@app.post("/api/assinar/biometria/options")
def assinar_biometria_options(data: SignBiometricIn, request: Request,
                              authorization: str = Header(default="")):
    """Desafio de digital/rosto amarrado a ESTE documento e certificado."""
    db, user = current_user(authorization)
    if user.role == "leitura":
        db.close(); raise HTTPException(403, "Seu perfil é somente leitura.")
    row = get_cert_scoped(db, user, data.cert_serial)
    if cert_status(row) in ("revogado", "vencido"):
        db.close(); raise HTTPException(400, "Certificado revogado ou vencido não assina.")
    if not row.key_enc:
        db.close(); raise HTTPException(400, "Certificado de CSR assina no dispositivo do titular (a chave não está no servidor).")
    digest = (data.pdf_sha256 or "").strip().lower()
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        db.close(); raise HTTPException(400, "Não consegui conferir o documento. Escolha o PDF de novo.")
    origin, rp_id = _webauthn_origin_rp(request)
    rows = [r for r in _webauthn_rows(db, user) if r.rp_id == rp_id]
    if not rows:
        db.close()
        raise HTTPException(428, "Para assinar, primeiro cadastre a digital ou o rosto "
                                 "deste aparelho no botão abaixo. A leitura facial é feita "
                                 "pelo próprio aparelho: o sistema não guarda foto do rosto "
                                 "nem faz reconhecimento facial.")
    cid, challenge = _webauthn_new_challenge(
        "sign", user.username, origin, rp_id,
        {"cert_serial": row.serial, "pdf_sha256": digest,
         "filename": (data.filename or "")[:240]})
    db.close()
    return {"challenge_id": cid, "publicKey": {
        "challenge": _b64e(challenge), "rpId": rp_id, "timeout": 120000,
        "userVerification": "required", "hints": ["client-device"],
        "allowCredentials": [{"type": "public-key", "id": r.credential_id,
                              "transports": ["internal"]} for r in rows]}}


@app.post("/api/assinar")
def assinar(data: SignIn, request: Request, authorization: str = Header(default="")):
    db, user = current_user(authorization)
    if user.role == "leitura":
        db.close(); raise HTTPException(403, "Seu perfil é somente leitura.")
    row = get_cert_scoped(db, user, data.cert_serial)
    if cert_status(row) in ("revogado", "vencido"):
        db.close(); raise HTTPException(400, "Certificado revogado ou vencido não assina.")
    if not row.key_enc:
        db.close(); raise HTTPException(400, "Certificado de CSR assina no dispositivo do titular (a chave não está no servidor).")
    try:
        pdf = base64.b64decode(data.pdf_b64)
    except Exception:
        db.close(); raise HTTPException(400, "Arquivo inválido.")
    if not pdf.startswith(b"%PDF") or len(pdf) > 20_000_000:
        db.close(); raise HTTPException(400, "Envie um PDF válido de até 20 MB.")
    digest = hashlib.sha256(pdf).hexdigest()
    # Segurança: sem confirmar a digital/rosto DESTE aparelho, não assina.
    if not data.challenge_id or not data.credential:
        db.close()
        raise HTTPException(428, "Para assinar, confirme a digital ou o rosto deste "
                                 "aparelho. Se ainda não cadastrou, toque em Cadastrar "
                                 "digital / rosto neste aparelho, aqui na tela de assinatura.")
    entry = _webauthn_take_challenge(data.challenge_id, "sign")
    origin, rp_id = _webauthn_origin_rp(request)
    if (entry["username"], entry["origin"], entry["rp_id"]) != (user.username, origin, rp_id) \
            or entry.get("cert_serial") != row.serial or entry.get("pdf_sha256") != digest:
        db.close()
        raise HTTPException(400, "A confirmação de biometria não confere com este "
                                 "documento. Toque em assinar de novo e confirme no aparelho.")
    try:
        cred_row = _webauthn_verify_assertion(db, user, origin, rp_id, entry, data.credential)
    except Exception:
        db.close()
        raise HTTPException(401, "Não consegui confirmar a digital/rosto deste aparelho. "
                                 "Nada foi assinado. Tente de novo; se o Google pedir o "
                                 "padrão de bolinha de outro dispositivo, cancele.")
    key = serialization.load_pem_private_key(dec(row.key_enc).encode(), None)
    if isinstance(key, rsa.RSAPrivateKey):
        sig = key.sign(pdf, padding.PKCS1v15(), hashes.SHA256())
    else:
        sig = key.sign(pdf, ec.ECDSA(hashes.SHA256()))
    code = secrets.token_urlsafe(12)
    agora = now()
    rec = SignatureRec(code=code, company_id=row.company_id, filename=data.filename[:240],
                       doc_sha256=digest, signature_b64=base64.b64encode(sig).decode(),
                       cert_serial=row.serial, signer=row.titular,
                       consent=data.consentimento[:500], signed_by=user.username,
                       signed_at=agora,
                       biometric_method="Digital/rosto deste aparelho (WebAuthn)",
                       biometric_at=agora,
                       biometric_credential=hashlib.sha256(
                           cred_row.credential_id.encode()).hexdigest()[:16])
    # PDF assinado: documento original + página do selo com QR Code impresso
    # para verificação + anexo com a assinatura destacada e o link.
    try:
        from pypdf import PdfReader, PdfWriter
        reader, writer = PdfReader(io.BytesIO(pdf)), PdfWriter()
        for page in reader.pages:
            writer.add_page(page)
        writer.add_page(PdfReader(io.BytesIO(_selo_pdf(rec))).pages[0])
        writer.add_metadata({"/Title": data.filename, "/Author": row.titular,
                             "/Subject": f"Assinatura eletrônica privada IDEIA CERT — verificar em {PUBLIC_URL}/verificar/{code}"})
        writer.add_attachment("assinatura-ideia-cert.json", json.dumps(
            {"codigo": code, "serial": row.serial, "assinante": row.titular,
             "sha256_original": rec.doc_sha256, "assinatura_b64": rec.signature_b64,
             "biometria": rec.biometric_method,
             "verificar": f"{PUBLIC_URL}/verificar/{code}", "aviso": AVISO}, indent=2).encode())
        buf = io.BytesIO(); writer.write(buf)
        signed_b64 = base64.b64encode(buf.getvalue()).decode()
        rec.signed_pdf_enc = enc(signed_b64)  # guardado cifrado p/ baixar no histórico/verificação
    except Exception:
        db.rollback(); db.close()
        raise HTTPException(400, "Não consegui acrescentar a página do selo com QR Code "
                                 "neste PDF (ele pode estar protegido ou corrompido). "
                                 "Nada foi assinado.")
    cred_row.sign_count = max(int(cred_row.sign_count or 0), entry.get("_sign_count", 0))
    cred_row.last_used_at = agora
    audit(db, user.username,
          f"confirmou digital/rosto e assinou PDF {data.filename} com {row.serial}")
    db.add(rec); db.commit()
    qr_svg = ""
    try:
        import segno
        qr_svg = segno.make(f"{PUBLIC_URL}/verificar/{code}", error="m").svg_inline(scale=4)
    except Exception:
        pass
    out = {"code": code, "link": f"{PUBLIC_URL}/verificar/{code}", "qr_svg": qr_svg,
           "sha256": rec.doc_sha256, "assinante": row.titular,
           "data_hora": fmt_dt(rec.signed_at, seconds=True),
           "biometria": rec.biometric_method,
           "pdf_assinado_b64": signed_b64, "aviso": AVISO}
    db.close(); return out


@app.get("/api/assinaturas")
def assinaturas(authorization: str = Header(default="")):
    db, user = current_user(authorization)
    q = db.query(SignatureRec)
    if user.role != "plataforma":
        q = q.filter_by(company_id=user.company_id)
    out = [{"code": r.code, "filename": r.filename, "assinante": r.signer,
            "serial": r.cert_serial, "data": fmt_dt(r.signed_at),
            "biometria": bool(r.biometric_method),
            "link": f"{PUBLIC_URL}/verificar/{r.code}",
            "download_url": f"/api/assinaturas/{r.code}/pdf",
            "tem_pdf": bool(r.signed_pdf_enc)}
           for r in q.order_by(SignatureRec.id.desc()).limit(100).all()]
    db.close(); return out


def _pdf_texto(t):
    """Texto p/ PDF em WinAnsi (acentos do português) escapado."""
    raw = str(t or "").encode("cp1252", "replace")
    return raw.replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)")


def _quebrar(t, largura):
    import textwrap
    linhas = []
    for parte in str(t or "").split("\n"):
        linhas += textwrap.wrap(parte, width=largura, break_long_words=True,
                                break_on_hyphens=False) or [""]
    return linhas


def _selo_pdf(rec, antigo=False):
    """Página do selo (A4) com QR Code de verificação impresso.

    Vai como última página do PDF assinado e também é o comprovante das
    assinaturas antigas. QR desenhado em vetor (nítido na impressão),
    apontando para a página pública de verificação.
    """
    link = f"{PUBLIC_URL}/verificar/{rec.code}"
    ops = []
    def rect(x, y, w, h, cor, borda=None):
        ops.append(f"{cor} rg {x:.1f} {y:.1f} {w:.1f} {h:.1f} re f")
        if borda:
            ops.append(f"{borda} RG 1 w {x:.1f} {y:.1f} {w:.1f} {h:.1f} re S")
    def texto(x, y, t, fonte="F1", tam=11, cor="0.07 0.16 0.32"):
        ops.append(f"BT {cor} rg /{fonte} {tam} Tf {x:.1f} {y:.1f} Td (".encode()
                   + _pdf_texto(t) + b") Tj ET")
    def bloco(x, y, linhas, fonte="F1", tam=11, passo=15, cor="0.07 0.16 0.32"):
        for linha in linhas:
            texto(x, y, linha, fonte, tam, cor); y -= passo
        return y
    # cabeçalho azul-marinho + faixa laranja
    rect(0, 726, 595, 116, "0.03 0.11 0.25")
    rect(0, 718, 595, 8, "0.98 0.45 0.09")
    texto(48, 792, "IDEIA CERT DIGITAL", "F2", 23, "1 1 1")
    texto(48, 766, "IDEIA TECNOLOGIA — Certificadora Digital", "F1", 12.5, "0.80 0.87 0.98")
    texto(48, 744, "Segurança, identidade e confiança digital.", "F1", 11.5, "1 0.72 0.45")
    y = 688
    y = bloco(48, y, _quebrar(
        "Comprovante de assinatura eletrônica privada" if antigo
        else "Documento assinado eletronicamente", 42), "F2", 18, 22)
    y -= 4
    # QR Code vetorial à direita, com margem de silêncio p/ leitura impressa
    import segno
    qr = segno.make(link, error="m")
    matriz = [list(linha) for linha in qr.matrix]
    n = len(matriz); caixa = 184.0; qx, qy = 363.0, y - caixa + 18
    rect(qx, qy, caixa, caixa, "1 1 1", "0.75 0.80 0.88")
    modulo = caixa / (n + 8)
    ops.append("0 0 0 rg")
    for i, linha in enumerate(matriz):
        j = 0
        while j < n:
            if linha[j]:
                k = j
                while k < n and linha[k]:
                    k += 1
                ops.append(f"{qx + (j + 4) * modulo:.2f} {qy + caixa - (i + 5) * modulo:.2f} "
                           f"{(k - j) * modulo:.2f} {modulo:.2f} re f")
                j = k
            else:
                j += 1
    bloco(qx, qy - 18, ["Aponte a câmera do celular", "para o QR Code e confira",
                        "esta assinatura."], "F2", 10.5, 14)
    # dados da assinatura à esquerda do QR
    campos = [("Arquivo", rec.filename), ("Assinante", rec.signer),
              ("Data/hora", fmt_dt(rec.signed_at, seconds=True) + " (Fortaleza)"),
              ("Serial do certificado", rec.cert_serial),
              ("Código de verificação", rec.code),
              ("Biometria", rec.biometric_method or
               "Não exigida nesta assinatura antiga")]
    cy = y
    for rotulo, valor in campos:
        texto(48, cy, rotulo.upper(), "F2", 8.5, "0.98 0.45 0.09"); cy -= 14
        cy = bloco(48, cy, _quebrar(valor, 34), "F1", 11.5, 15) - 6
    y = min(cy, qy - 62) - 10
    texto(48, y, "VERIFICAR ESTA ASSINATURA", "F2", 8.5, "0.98 0.45 0.09"); y -= 15
    y = bloco(48, y, _quebrar(link, 72), "F1", 11, 15) - 8
    texto(48, y, "SHA-256 DO DOCUMENTO ORIGINAL", "F2", 8.5, "0.98 0.45 0.09"); y -= 15
    sha = rec.doc_sha256 or ""
    y = bloco(48, y, [sha[:32], sha[32:]], "F3", 10.5, 14) - 8
    if rec.consent:
        texto(48, y, "CONSENTIMENTO REGISTRADO", "F2", 8.5, "0.98 0.45 0.09"); y -= 15
        y = bloco(48, y, _quebrar(rec.consent, 78), "F1", 11, 15) - 8
    # caixa de segurança
    seguranca = [
        "• A assinatura foi confirmada com a digital ou o rosto do aparelho de quem assinou.",
        "• A leitura facial é feita pelo próprio aparelho: este sistema não guarda foto",
        "  do rosto nem faz reconhecimento ou identificação facial.",
        "• O QR Code abre a verificação pública; o SHA-256 confere se o documento",
        "  original foi alterado depois da assinatura.",
    ] if rec.biometric_method else [
        "• O QR Code abre a verificação pública; o SHA-256 confere se o documento",
        "  original foi alterado depois da assinatura.",
    ]
    altura = 30 + 15 * len(seguranca)
    rect(48, y - altura + 18, 499, altura, "0.93 0.96 1", "0.75 0.80 0.88")
    texto(62, y, "Segurança desta assinatura", "F2", 12)
    bloco(62, y - 19, seguranca, "F1", 10.5, 15)
    y -= altura + 12
    if antigo:
        y = bloco(48, y, _quebrar(
            "Assinatura feita antes desta versão: o documento original não ficava "
            "guardado no sistema, por isso este arquivo é o comprovante da assinatura. "
            "Assine novamente para guardar o PDF assinado completo, com esta página "
            "do selo no final.", 84), "F1", 10.5, 14) - 8
    else:
        y = bloco(48, y, _quebrar(
            "Esta é a página do selo. O documento original está nas páginas anteriores "
            "deste PDF; imprima esta página junto para o QR Code acompanhar o papel.", 84),
            "F1", 10.5, 14) - 8
    bloco(48, max(y, 64), _quebrar(
        "Certificado PRIVADO IDEIA TECNOLOGIA — não é e-CPF/e-CNPJ/A1/A3 oficial "
        "ICP-Brasil.", 84), "F2", 10.5, 14, "0.72 0.30 0.02")
    stream = b"\n".join(o if isinstance(o, bytes) else o.encode() for o in ops)
    objs = [b"<< /Type /Catalog /Pages 2 0 R >>",
            b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] "
            b"/Resources << /Font << /F1 4 0 R /F2 5 0 R /F3 6 0 R >> >> "
            b"/Contents 7 0 R >>",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica "
            b"/Encoding /WinAnsiEncoding >>",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold "
            b"/Encoding /WinAnsiEncoding >>",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier "
            b"/Encoding /WinAnsiEncoding >>",
            b"<< /Length " + str(len(stream)).encode() + b" >>\nstream\n"
            + stream + b"\nendstream"]
    out = bytearray(b"%PDF-1.4\n"); offsets = []
    for i, o in enumerate(objs, 1):
        offsets.append(len(out)); out += f"{i} 0 obj\n".encode() + o + b"\nendobj\n"
    xref = len(out)
    out += f"xref\n0 {len(objs)+1}\n0000000000 65535 f \n".encode()
    for off in offsets:
        out += f"{off:010d} 00000 n \n".encode()
    out += (f"trailer\n<< /Size {len(objs)+1} /Root 1 0 R >>\n"
            f"startxref\n{xref}\n%%EOF").encode()
    return bytes(out)


def _comprovante_pdf(rec):
    """Comprovante c/ selo e QR p/ assinaturas antigas (sem documento guardado)."""
    return _selo_pdf(rec, antigo=True)


@app.get("/api/assinaturas/{code}/pdf")
def baixar_pdf_assinado(code: str, authorization: str = Header(default="")):
    """Baixar o PDF assinado (login da empresa dona ou plataforma)."""
    db, user = current_user(authorization)
    rec = db.query(SignatureRec).filter_by(code=code).first()
    if not rec or (user.role != "plataforma" and rec.company_id != user.company_id):
        db.close(); raise HTTPException(404, "Assinatura não encontrada.")
    nome = re.sub(r"[^A-Za-z0-9._-]+", "-", rec.filename or "documento.pdf")
    if rec.signed_pdf_enc:
        data = base64.b64decode(dec(rec.signed_pdf_enc))
        fname = nome if nome.lower().startswith("assinado-") else f"assinado-{nome}"
    else:
        data = _comprovante_pdf(rec)
        fname = f"comprovante-assinatura-{rec.code}.pdf"
    audit(db, user.username, f"PDF assinado baixado {rec.code}")
    db.commit(); db.close()
    return Response(data, media_type="application/pdf", headers={
        "Content-Disposition": f'attachment; filename="{fname}"'})


@app.get("/api-public/verificar/{code}")
def verificar_publico(code: str):
    db = Session()
    rec = db.query(SignatureRec).filter_by(code=code).first()
    if not rec:
        db.close(); raise HTTPException(404, "Código de verificação não encontrado.")
    cert_row = db.query(Cert).filter_by(serial=rec.cert_serial).first()
    out = {"autentico_registro": True, "arquivo": rec.filename, "assinante": rec.signer,
           "serial": rec.cert_serial, "sha256": rec.doc_sha256,
           "data_hora": fmt_dt(rec.signed_at, seconds=True),
           "biometria": rec.biometric_method or "",
           "link": f"{PUBLIC_URL}/verificar/{rec.code}",
           "certificado_status": cert_status(cert_row) if cert_row else "desconhecido",
           "consentimento": rec.consent, "tem_pdf": bool(rec.signed_pdf_enc),
           "download_url": f"/api/assinaturas/{rec.code}/pdf", "aviso": AVISO}
    db.close(); return out


@app.post("/api-public/verificar/{code}/arquivo")
def verificar_arquivo(code: str, body: dict):
    db = Session()
    rec = db.query(SignatureRec).filter_by(code=code).first()
    if not rec:
        db.close(); raise HTTPException(404, "Código não encontrado.")
    pdf = base64.b64decode(body.get("pdf_b64") or "")
    digest = hashlib.sha256(pdf).hexdigest()
    cert_row = db.query(Cert).filter_by(serial=rec.cert_serial).first()
    cert = x509.load_pem_x509_certificate(cert_row.cert_pem.encode())
    pub = cert.public_key(); sig = base64.b64decode(rec.signature_b64)
    try:
        if isinstance(pub, rsa.RSAPublicKey):
            pub.verify(sig, pdf, padding.PKCS1v15(), hashes.SHA256())
        else:
            pub.verify(sig, pdf, ec.ECDSA(hashes.SHA256()))
        assinatura_ok = True
    except Exception:
        assinatura_ok = False
    db.close()
    return {"hash_confere": digest == rec.doc_sha256, "assinatura_criptografica_valida": assinatura_ok,
            "integro": digest == rec.doc_sha256 and assinatura_ok}


# ---------------------------------------------------------------- PKI pública
@app.get("/pki/{nome}.pem")
def pki_pem(nome: str):
    db = Session(); root, inter, _ = load_ca(db)
    if nome == "raiz":
        data = root.public_bytes(serialization.Encoding.PEM)
    elif nome == "intermediaria":
        data = inter.public_bytes(serialization.Encoding.PEM)
    elif nome == "cadeia":
        data = inter.public_bytes(serialization.Encoding.PEM) + root.public_bytes(serialization.Encoding.PEM)
    elif nome == "crl":
        data = build_crl(db).public_bytes(serialization.Encoding.PEM)
    else:
        db.close(); raise HTTPException(404, "Arquivo não encontrado.")
    db.close()
    return Response(data, media_type="application/x-pem-file",
                    headers={"Content-Disposition": f'attachment; filename="{nome}.pem"'})


@app.post("/ocsp")
async def ocsp_responder(request: Request):
    body = await request.body()
    try:
        req = ocsp.load_der_ocsp_request(body)
    except Exception:
        raise HTTPException(400, "Requisição OCSP inválida.")
    db = Session(); _, inter, inter_key = load_ca(db)
    row = db.query(Cert).filter_by(serial=format(req.serial_number, "X")).first()
    builder = ocsp.OCSPResponseBuilder()
    if not row:
        resp = builder.build_unsuccessful(ocsp.OCSPResponseStatus.UNAUTHORIZED)
        db.close(); return Response(resp.public_bytes(serialization.Encoding.DER),
                                    media_type="application/ocsp-response")
    cert = x509.load_pem_x509_certificate(row.cert_pem.encode())
    if row.status == "revogado":
        builder = builder.add_response(cert, inter, hashes.SHA256(),
                                       ocsp.OCSPCertStatus.REVOKED, now(), now() + timedelta(hours=12),
                                       aware(row.revoked_at) or now(), x509.ReasonFlags.unspecified)
    else:
        builder = builder.add_response(cert, inter, hashes.SHA256(),
                                       ocsp.OCSPCertStatus.GOOD, now(), now() + timedelta(hours=12),
                                       None, None)
    resp = builder.responder_id(ocsp.OCSPResponderEncoding.HASH, inter).sign(inter_key, hashes.SHA256())
    db.close()
    return Response(resp.public_bytes(serialization.Encoding.DER), media_type="application/ocsp-response")


@app.post("/api/api-keys")
def criar_api_key(body: dict, authorization: str = Header(default="")):
    db, user = current_user(authorization)
    if user.role not in ("plataforma", "admin"):
        db.close(); raise HTTPException(403, "Só administrador cria chave de API.")
    raw = "icd_" + secrets.token_urlsafe(32)
    cid = int(body.get("company_id") or user.company_id) if user.role == "plataforma" else user.company_id
    db.add(ApiKey(company_id=cid, nome=body.get("nome", "Integração"),
                  key_hash=hashlib.sha256(raw.encode()).hexdigest(), prefix=raw[:12]))
    audit(db, user.username, "Chave de API criada"); db.commit(); db.close()
    return {"api_key": raw, "aviso": "Copie agora: a chave não é mostrada de novo. Use no cabeçalho X-API-Key."}


@app.get("/api/api-keys")
def listar_api_keys(authorization: str = Header(default="")):
    db, user = current_user(authorization)
    q = db.query(ApiKey)
    if user.role != "plataforma":
        q = q.filter_by(company_id=user.company_id)
    out = [{"id": k.id, "nome": k.nome, "prefixo": k.prefix, "ativa": bool(k.active),
            "company_id": k.company_id} for k in q.all()]
    db.close(); return out


@app.post("/api/empresas/{cid}/bloquear")
def bloquear_cliente(cid: int, body: dict, authorization: str = Header(default="")):
    """Administrador da plataforma bloqueia/desbloqueia cliente (sessão cai na hora)."""
    db, user = current_user(authorization)
    if user.role != "plataforma":
        db.close(); raise HTTPException(403, "Só o administrador da plataforma bloqueia clientes.")
    comp = db.query(Company).get(cid)
    if not comp:
        db.close(); raise HTTPException(404, "Cliente não encontrado.")
    bloquear = bool(body.get("bloquear", True))
    comp.active = 0 if bloquear else 1
    audit(db, user.username, f"Cliente {comp.nome} (#{cid}) {'BLOQUEADO' if bloquear else 'DESBLOQUEADO'}")
    db.commit(); db.close()
    return {"ok": True, "id": cid, "bloqueado": bloquear,
            "mensagem": "Cliente bloqueado: login e sessão encerrados." if bloquear else "Cliente desbloqueado: já pode entrar."}


# ---------------------------------------------------------------- empresas/usuários/etc
RESOURCES = {"empresas": (Company, ["nome", "documento", "email", "whatsapp", "plano", "active"]),
             "usuarios": (User, ["nome", "role", "active"]),
             "revendedores": (Reseller, ["nome", "email", "whatsapp", "comissao_pct", "active", "pix_key", "documento"])}


@app.get("/api/auditoria")
def auditoria(authorization: str = Header(default="")):
    db, user = current_user(authorization)
    if user.role not in ("plataforma", "admin"):
        db.close(); raise HTTPException(403, "Auditoria é do administrador.")
    rows = db.query(Audit).order_by(Audit.id.desc()).limit(200).all()
    if user.role != "plataforma":
        rows = [r for r in rows if r.username == user.username]
    out = [{"data": aware(r.at).strftime("%d/%m/%Y %H:%M"), "usuario": r.username, "acao": r.action}
           for r in rows]
    db.close(); return out


# ---------------------------------------------------------------- API integração
def api_key_company(db, key):
    if not key:
        raise HTTPException(401, "Informe a chave no cabeçalho X-API-Key.")
    row = db.query(ApiKey).filter_by(key_hash=hashlib.sha256(key.encode()).hexdigest(), active=1).first()
    if not row:
        raise HTTPException(401, "Chave de API inválida ou revogada.")
    return row.company_id


@app.get("/api/v1/certificados/{serial}")
def api_v1_status(serial: str, x_api_key: str = Header(default="")):
    """Integração Drogaria/Oficina/DJ/SYDE: status de um certificado privado."""
    db = Session(); cid = api_key_company(db, x_api_key)
    row = db.query(Cert).filter_by(serial=serial.upper()).first()
    if not row or (cid and row.company_id != cid):
        db.close(); raise HTTPException(404, "Certificado não encontrado para esta chave.")
    out = cert_json(row); db.close(); return out


@app.get("/api/v1/verificar-assinatura/{code}")
def api_v1_assinatura(code: str, x_api_key: str = Header(default="")):
    db = Session(); api_key_company(db, x_api_key); db.close()
    return verificar_publico(code)


# ---------------------------------------------------------------- planos/pagamento
@app.get("/api/config")
def config(authorization: str = Header(default="")):
    db, user = current_user(authorization)
    out = {"planos": PLANOS, **mp_status(db),
           "webhook_url": f"{PUBLIC_URL}/webhooks/mercadopago",
           "pki": {"raiz": f"{PUBLIC_URL}/pki/raiz.pem", "intermediaria": f"{PUBLIC_URL}/pki/intermediaria.pem",
                   "cadeia": f"{PUBLIC_URL}/pki/cadeia.pem", "crl": f"{PUBLIC_URL}/pki/crl.pem",
                   "ocsp": f"{PUBLIC_URL}/ocsp"},
           "icp_brasil": "Módulo futuro: certificados oficiais só mediante parceria credenciada autorizada. "
                         "Os certificados desta plataforma são privados."}
    db.close(); return out


@app.post("/api/config/mercadopago")
def config_mp(body: dict, authorization: str = Header(default="")):
    db, user = current_user(authorization)
    if user.role != "plataforma":
        db.close(); raise HTTPException(403, "Mercado Pago é configurado só pelo administrador da plataforma.")
    token = (body.get("access_token") or "").strip()
    secret = (body.get("webhook_secret") or "").strip()
    # Campo vazio = manter o que já está salvo (nunca apaga o outro).
    if token:
        set_setting(db, "mp_token_enc", enc(token))
    if secret:
        set_setting(db, "mp_webhook_secret_enc", enc(secret))
    if not token and not secret and not _setting_ok(db, "mp_token_enc"):
        db.close(); raise HTTPException(400, "Cole o Access Token do Mercado Pago e toque Salvar. "
                                             "A chave secreta do webhook pode ser salva depois, sozinha.")
    audit(db, user.username, "Mercado Pago configurado (valores cifrados)"); db.commit()
    st = mp_status(db); db.close()
    partes = []
    if token: partes.append("Access Token salvo")
    if secret: partes.append("chave secreta do webhook salva")
    if not partes: partes.append("nada novo colado — o que já estava salvo foi mantido")
    return {"ok": True, **st,
            "mensagem": "✅ " + " e ".join(partes) + ", cifrado no sistema. "
                        + ("Mercado Pago conectado." if st["mp_conectado"] else
                           "Ainda falta o Access Token para conectar.")
                        + " Nunca envie token pelo chat."}


@app.post("/api/planos/checkout")
def checkout(body: dict, authorization: str = Header(default="")):
    db, user = current_user(authorization)
    plano = body.get("plano") or "essencial"
    if plano not in PLANOS or not user.company_id:
        db.close(); raise HTTPException(400, "Plano inválido ou conta da plataforma não assina plano.")
    if not dec(get_setting(db, "mp_token_enc") or ""):
        db.close(); raise HTTPException(503, "Pagamento ainda não conectado: o administrador precisa colar o Access Token "
                                              "do Mercado Pago em Configurações (só dentro do sistema).")
    comp = db.query(Company).get(user.company_id)
    sub = _nova_assinatura(db, comp, plano)
    try:
        link = _mp_preferencia(db, comp, sub)
    except Exception as e:
        db.rollback(); db.close()
        raise HTTPException(502, f"Mercado Pago recusou a cobrança: {e}")
    db.commit(); sid = sub.id; db.close()
    return {"link_pagamento": link, "assinatura_id": sid}


@app.get("/webhooks/mercadopago", response_class=HTMLResponse)
def webhook_mp_info():
    """Página informativa para quem abre o endereço do webhook no navegador.

    O GET não configura nada e não recebe pagamento: ele apenas explica que
    este endereço deve ser colado no Mercado Pago. As notificações reais
    continuam chegando pelo POST abaixo, com a validação de assinatura.
    """
    endereco = f"{PUBLIC_URL}/webhooks/mercadopago"
    return HTMLResponse(f"""<!doctype html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>Webhook do Mercado Pago — IDEIA CERT DIGITAL</title>
<style>
  *{{box-sizing:border-box}}
  body{{margin:0;font-family:system-ui,-apple-system,"Segoe UI",sans-serif;background:#eef3fa;color:#14243d}}
  main{{max-width:680px;margin:0 auto;padding:28px 18px 44px}}
  .card{{background:#fff;border:1px solid #d8e2f0;border-radius:18px;padding:26px 22px;box-shadow:0 10px 30px rgba(20,36,61,.08)}}
  .marca{{font-weight:800;letter-spacing:.04em;color:#0b2a5b;font-size:14px}}
  h1{{font-size:28px;line-height:1.2;margin:10px 0 12px}}
  p,li{{font-size:17px;line-height:1.55}}
  .ok{{background:#eaf7ee;border:1px solid #b9dfc4;border-radius:12px;padding:14px 16px}}
  .endereco{{display:block;overflow-wrap:anywhere;background:#0b2a5b;color:#fff;border-radius:12px;
             padding:15px 16px;font:600 15px/1.5 ui-monospace,SFMono-Regular,Consolas,monospace}}
  button,a.botao{{display:inline-block;border:0;border-radius:12px;padding:13px 18px;font-size:16px;
                  font-weight:700;cursor:pointer;text-decoration:none}}
  button{{background:#f97316;color:#fff;margin:14px 8px 4px 0}}
  a.botao{{background:#e8eff9;color:#0b2a5b;margin-top:14px}}
  .aviso{{color:#52657d;font-size:15px}}
</style>
</head>
<body>
<main>
  <section class="card">
    <div class="marca">IDEIA CERT DIGITAL · IDEIA TECNOLOGIA</div>
    <h1>Este endereço é só para colar no Mercado Pago</h1>
    <p class="ok"><strong>Está tudo certo.</strong> Abrir esta página no navegador não configura
    nada e não faz pagamento. Ela existe apenas para o Mercado Pago avisar o sistema quando um
    pagamento for aprovado, recusado ou estornado.</p>
    <p>Copie o endereço abaixo e cole em <strong>Mercado Pago Developers → Suas integrações →
    sua aplicação → Webhooks → Configurar notificações</strong>:</p>
    <code class="endereco" id="endereco">{endereco}</code>
    <button type="button" onclick="copiar()">Copiar endereço</button>
    <a class="botao" href="/">Voltar ao sistema</a>
    <p id="copiado" aria-live="polite"></p>
    <ol>
      <li>Salve a configuração no Mercado Pago.</li>
      <li>Copie a <strong>assinatura secreta</strong> gerada lá.</li>
      <li>Volte ao IDEIA CERT DIGITAL e cole essa assinatura, junto com o Access Token,
      somente dentro do sistema — nunca pelo chat.</li>
    </ol>
    <p class="aviso">Por segurança, as notificações reais são recebidas separadamente e a
    assinatura do Mercado Pago é conferida antes de liberar qualquer plano.</p>
  </section>
</main>
<script>
async function copiar(){{
  const texto=document.getElementById('endereco').textContent.trim();
  try{{await navigator.clipboard.writeText(texto);
       document.getElementById('copiado').textContent='Endereço copiado.';}}
  catch(e){{document.getElementById('copiado').textContent=
       'Não consegui copiar automaticamente. Toque e segure no endereço azul para copiar.';}}
}}
</script>
</body>
</html>""")


@app.post("/webhooks/mercadopago")
async def webhook_mp(request: Request):
    body = await request.body()
    db = Session()
    secret = dec(get_setting(db, "mp_webhook_secret_enc") or "")
    if secret:
        ts = request.headers.get("x-signature", "")
        parts = dict(p.split("=", 1) for p in ts.split(",") if "=" in p)
        data_id = (request.query_params.get("data.id") or "").lower()
        manifest = f"id:{data_id};request-id:{request.headers.get('x-request-id','')};ts:{parts.get('ts','')};"
        calc = hmac.new(secret.encode(), manifest.encode(), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(calc, parts.get("v1", "")):
            db.close(); raise HTTPException(401, "Assinatura do webhook inválida.")
    try:
        payload = json.loads(body or b"{}")
    except Exception:
        payload = {}
    payment_id = str((payload.get("data") or {}).get("id") or request.query_params.get("data.id") or "")
    token = dec(get_setting(db, "mp_token_enc") or "")
    if payment_id and token:
        req = urllib.request.Request(f"https://api.mercadopago.com/v1/payments/{payment_id}",
                                     headers={"Authorization": f"Bearer {token}"})
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                pay = json.loads(r.read())
        except Exception:
            db.close(); return {"ok": False}
        ref = pay.get("external_reference") or ""
        if ref.startswith("cert-sub-"):
            sub = db.query(Subscription).get(int(ref.split("-")[-1]))
            if sub and pay.get("status") == "approved" and sub.status != "aprovada":
                if abs(float(pay.get("transaction_amount") or 0) - sub.valor) < 0.01:
                    sub.status = "aprovada"; sub.mp_payment_id = payment_id; sub.paid_at = now()
                    if sub.comissao_valor:
                        sub.comissao_status = "a_receber"
                    comp = db.query(Company).get(sub.company_id)
                    comp.plano = sub.plano
                    base = max(aware(comp.paid_until) or now(), now())
                    comp.paid_until = base + timedelta(days=30)
                    audit(db, "mercadopago", f"Plano {sub.plano} liberado empresa {comp.id}")
            elif sub and pay.get("status") in ("refunded", "charged_back") and sub.status == "aprovada":
                sub.status = "estornada"
                if sub.comissao_valor:
                    sub.comissao_status = "estornada"
                comp = db.query(Company).get(sub.company_id)
                comp.paid_until = now()
                audit(db, "mercadopago", f"Estorno revogou plano empresa {comp.id}")
            db.commit()
    db.close(); return {"ok": True}


# ---------- Digital / rosto neste aparelho (WebAuthn) ----------
def _b64e(raw):
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def _b64d(value):
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


_WEBAUTHN_CHALLENGES = {}
_WEBAUTHN_TTL = 5 * 60


class PasskeyLoginIn(BaseModel):
    username: str = Field(max_length=160)


class PasskeyVerifyIn(BaseModel):
    challenge_id: str = Field(max_length=120)
    credential: dict
    device_name: str = Field(default="", max_length=120)


def _webauthn_origin_rp(request):
    host = (request.headers.get("host") or "").strip().lower()
    if not host or "/" in host or " " in host:
        raise HTTPException(400, "Endereço do sistema inválido para a biometria.")
    proto = (request.headers.get("x-forwarded-proto") or request.url.scheme or "").split(",")[0].strip().lower()
    rp_id = host.split(":")[0].strip("[]")
    if proto != "https" and rp_id not in {"localhost", "127.0.0.1", "::1"}:
        raise HTTPException(400, "A digital/rosto só funciona no endereço seguro (https) "
                                 "do sistema ou neste computador. Entre com a senha por aqui.")
    return f"{proto}://{host}", rp_id


def _pw_fingerprint(u):
    return hashlib.sha256((u.password_hash or "").encode()).hexdigest()[:32]


def _usuario_ativo(s, username):
    return s.query(User).filter_by(
        username=(username or "").strip().lower(), active=1).first()


def _auth_username(authorization):
    db, user = current_user(authorization)
    nome = user.username
    db.close()
    return nome


def _webauthn_rows(s, u):
    return s.query(WebAuthnCredential).filter_by(
        username=u.username, pw_fingerprint=_pw_fingerprint(u),
        revoked_at=None).order_by(WebAuthnCredential.created_at.desc()).all()


def _webauthn_new_challenge(purpose, username, origin, rp_id, extra=None):
    now = time.time()
    for k in [k for k, v in _WEBAUTHN_CHALLENGES.items() if v["expires_at"] < now]:
        _WEBAUTHN_CHALLENGES.pop(k, None)
    cid = secrets.token_urlsafe(24)
    challenge = secrets.token_bytes(32)
    _WEBAUTHN_CHALLENGES[cid] = {"challenge": challenge, "purpose": purpose,
        "username": username, "origin": origin, "rp_id": rp_id,
        "expires_at": now + _WEBAUTHN_TTL, **(extra or {})}
    return cid, challenge


def _webauthn_take_challenge(cid, purpose):
    entry = _WEBAUTHN_CHALLENGES.pop(cid or "", None)
    if entry is None or entry["purpose"] != purpose or entry["expires_at"] < time.time():
        raise HTTPException(400, "O pedido de digital/rosto venceu. Toque de novo para "
                                 "tentar outra vez; a senha continua valendo.")
    return entry


def _cbor_decode(data, offset=0, depth=0):
    """CBOR mínimo (mapas/listas/texto/bytes/números) do WebAuthn."""
    if depth > 12 or offset >= len(data):
        raise ValueError("cbor")
    first = data[offset]; offset += 1
    major, info = first >> 5, first & 31
    if info < 24:
        value = info
    elif info == 24:
        if offset >= len(data): raise ValueError("cbor")
        value = data[offset]; offset += 1
    elif info == 25:
        value = int.from_bytes(data[offset:offset + 2], "big"); offset += 2
    elif info == 26:
        value = int.from_bytes(data[offset:offset + 4], "big"); offset += 4
    elif info == 27:
        value = int.from_bytes(data[offset:offset + 8], "big"); offset += 8
    else:
        raise ValueError("cbor")
    if offset > len(data):
        raise ValueError("cbor")
    if major == 0:
        return value, offset
    if major == 1:
        return -1 - value, offset
    if major in (2, 3):
        end = offset + value
        if end > len(data): raise ValueError("cbor")
        raw = data[offset:end]
        return (raw if major == 2 else raw.decode("utf-8")), end
    if major == 4:
        items = []
        for _ in range(value):
            item, offset = _cbor_decode(data, offset, depth + 1)
            items.append(item)
        return items, offset
    if major == 5:
        items = {}
        for _ in range(value):
            key, offset = _cbor_decode(data, offset, depth + 1)
            item, offset = _cbor_decode(data, offset, depth + 1)
            items[key] = item
        return items, offset
    if major == 7:
        if info == 20: return False, offset
        if info == 21: return True, offset
        if info == 22: return None, offset
    raise ValueError("cbor")


def _webauthn_b64(value):
    if not isinstance(value, str) or len(value) > 200_000:
        raise ValueError("base64")
    return _b64d(value)


def _webauthn_client_data(raw, expected_type, challenge, origin):
    data = json.loads(raw.decode("utf-8"))
    if data.get("type") != expected_type:
        raise ValueError("type")
    if _webauthn_b64(data.get("challenge") or "") != challenge:
        raise ValueError("challenge")
    if data.get("origin") != origin or data.get("crossOrigin") is True:
        raise ValueError("origin")


def _webauthn_parse_auth_data(auth_data, rp_id, require_attested):
    if len(auth_data) < 37:
        raise ValueError("authData")
    if not hmac.compare_digest(auth_data[:32], hashlib.sha256(rp_id.encode()).digest()):
        raise ValueError("rp")
    flags = auth_data[32]
    if not flags & 0x01 or not flags & 0x04:  # presença + verificação da pessoa
        raise ValueError("flags")
    result = {"flags": flags, "sign_count": int.from_bytes(auth_data[33:37], "big")}
    offset = 37
    if flags & 0x40:  # dados da credencial nova
        if len(auth_data) < offset + 18:
            raise ValueError("attested")
        offset += 16
        cred_len = int.from_bytes(auth_data[offset:offset + 2], "big"); offset += 2
        credential_id = auth_data[offset:offset + cred_len]; offset += cred_len
        if len(credential_id) != cred_len or not credential_id:
            raise ValueError("credential")
        cose_key, offset = _cbor_decode(auth_data, offset)
        result["credential_id"] = credential_id
        result["cose_key"] = cose_key
    elif require_attested:
        raise ValueError("attested")
    return result


_P256_P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
_P256_A = _P256_P - 3
_P256_B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
_P256_G = (0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
           0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5)
_P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def _p256_add(p1, p2):
    if p1 is None: return p2
    if p2 is None: return p1
    x1, y1 = p1; x2, y2 = p2
    if x1 == x2 and (y1 + y2) % _P256_P == 0:
        return None
    if p1 == p2:
        slope = (3 * x1 * x1 + _P256_A) * pow(2 * y1, -1, _P256_P) % _P256_P
    else:
        slope = (y2 - y1) * pow((x2 - x1) % _P256_P, -1, _P256_P) % _P256_P
    x3 = (slope * slope - x1 - x2) % _P256_P
    return x3, (slope * (x1 - x3) - y1) % _P256_P


def _p256_mul(scalar, point):
    result = None
    addend = point
    while scalar:
        if scalar & 1:
            result = _p256_add(result, addend)
        addend = _p256_add(addend, addend)
        scalar >>= 1
    return result


def _ecdsa_p256_verify(public, message, signature):
    try:
        x = int.from_bytes(_webauthn_b64(public["x"]), "big")
        y = int.from_bytes(_webauthn_b64(public["y"]), "big")
        if not (0 < x < _P256_P and 0 < y < _P256_P):
            return False
        if (y * y - (x * x * x + _P256_A * x + _P256_B)) % _P256_P:
            return False
        if len(signature) < 8 or signature[0] != 0x30:
            return False
        pos = 2
        if signature[1] & 0x80:
            pos += signature[1] & 0x7F
        values = []
        for _ in range(2):
            if signature[pos] != 0x02:
                return False
            size = signature[pos + 1]
            values.append(int.from_bytes(signature[pos + 2:pos + 2 + size], "big"))
            pos += 2 + size
        r, s = values
        if not (1 <= r < _P256_N and 1 <= s < _P256_N):
            return False
        digest = int.from_bytes(hashlib.sha256(message).digest(), "big")
        w = pow(s, -1, _P256_N)
        point = _p256_add(_p256_mul(digest * w % _P256_N, _P256_G),
                          _p256_mul(r * w % _P256_N, (x, y)))
        return point is not None and point[0] % _P256_N == r
    except Exception:
        return False


def _rsa_verify(public, message, signature):
    try:
        modulus = int.from_bytes(_webauthn_b64(public["n"]), "big")
        exponent = int.from_bytes(_webauthn_b64(public["e"]), "big")
        size = (modulus.bit_length() + 7) // 8
        if size < 256 or exponent < 3 or len(signature) != size:
            return False
        encoded = pow(int.from_bytes(signature, "big"), exponent, modulus).to_bytes(size, "big")
        digest_info = bytes.fromhex("3031300d060960864801650304020105000420") + hashlib.sha256(message).digest()
        expected = b"\x00\x01" + b"\xff" * (size - len(digest_info) - 3) + b"\x00" + digest_info
        return hmac.compare_digest(encoded, expected)
    except Exception:
        return False


def _webauthn_public_key(cose_key):
    if not isinstance(cose_key, dict):
        raise ValueError("key")
    algorithm = cose_key.get(3)
    if algorithm == -7:  # ES256, curva P-256
        if cose_key.get(1) != 2 or cose_key.get(-1) != 1:
            raise ValueError("key")
        x, y = cose_key.get(-2), cose_key.get(-3)
        if not isinstance(x, bytes) or not isinstance(y, bytes) or len(x) != 32 or len(y) != 32:
            raise ValueError("key")
        public = {"x": _b64e(x), "y": _b64e(y)}
        xi, yi = int.from_bytes(x, "big"), int.from_bytes(y, "big")
        if (yi * yi - (xi * xi * xi + _P256_A * xi + _P256_B)) % _P256_P:
            raise ValueError("key")
        return algorithm, public
    if algorithm == -257:  # RS256
        n, e = cose_key.get(-1), cose_key.get(-2)
        if cose_key.get(1) != 3 or not isinstance(n, bytes) or not isinstance(e, bytes):
            raise ValueError("key")
        if len(n) < 256 or len(n) > 1024 or not (1 < len(e) <= 8):
            raise ValueError("key")
        return algorithm, {"n": _b64e(n), "e": _b64e(e)}
    raise ValueError("algorithm")


def _webauthn_out(row, rp_id):
    return {"id": row.id, "device_name": row.device_name or "Este aparelho",
            "created_at": row.created_at.isoformat() if row.created_at else None,
            "last_used_at": row.last_used_at.isoformat() if row.last_used_at else None,
            "this_address": row.rp_id == rp_id}


def _webauthn_verify_assertion(db, user, origin, rp_id, entry, credential):
    """Confere a digital/rosto DESTE aparelho (presença + verificação da pessoa).

    Levanta ValueError se não conferir. Não recebe nem guarda foto do rosto:
    quem lê a digital/rosto é o aparelho; aqui só a assinatura da chave pública.
    """
    credential = credential or {}
    response = credential.get("response") or {}
    raw_id = _webauthn_b64(credential.get("rawId") or credential.get("id") or "")
    row = db.query(WebAuthnCredential).filter_by(
        credential_id=_b64e(raw_id), username=user.username,
        pw_fingerprint=_pw_fingerprint(user), rp_id=rp_id,
        revoked_at=None).first()
    if row is None:
        raise ValueError("credential")
    client_data = _webauthn_b64(response.get("clientDataJSON") or "")
    _webauthn_client_data(client_data, "webauthn.get", entry["challenge"], origin)
    auth_data = _webauthn_b64(response.get("authenticatorData") or "")
    parsed = _webauthn_parse_auth_data(auth_data, rp_id, False)
    signature = _webauthn_b64(response.get("signature") or "")
    public = json.loads(row.public_key)
    signed = auth_data + hashlib.sha256(client_data).digest()
    verified = (_ecdsa_p256_verify(public, signed, signature)
                if row.algorithm == -7 else
                _rsa_verify(public, signed, signature)
                if row.algorithm == -257 else False)
    if not verified:
        raise ValueError("signature")
    if parsed["sign_count"] and row.sign_count and parsed["sign_count"] <= row.sign_count:
        raise ValueError("sign_count")
    entry["_sign_count"] = parsed["sign_count"]
    return row


def _login_payload(u):
    return {"token": make_token(u), "nome": u.nome, "role": u.role,
            "company_id": u.company_id, "versao": VERSAO}


@app.get("/api/auth/passkeys")
def list_passkeys(request: Request, authorization: str | None = Header(None)):
    sub = _auth_username(authorization)
    _, rp_id = _webauthn_origin_rp(request)
    with Session() as s:
        u = _usuario_ativo(s, sub)
        if not u:
            raise HTTPException(403, "Acesso bloqueado. Fale com a IDEIA TECNOLOGIA.")
        return {"credentials": [_webauthn_out(r, rp_id) for r in _webauthn_rows(s, u)],
                "message": "A digital e o rosto ficam só no aparelho. Aqui fica só a "
                           "chave pública; a senha continua valendo."}


@app.post("/api/auth/passkeys/register/options")
def passkey_register_options(request: Request, authorization: str | None = Header(None)):
    sub = _auth_username(authorization)
    origin, rp_id = _webauthn_origin_rp(request)
    with Session() as s:
        u = _usuario_ativo(s, sub)
        if not u:
            raise HTTPException(403, "Acesso bloqueado. Fale com a IDEIA TECNOLOGIA.")
        cid, challenge = _webauthn_new_challenge("register", u.username, origin, rp_id)
        user_handle = hashlib.sha256(f"ideia-cert|{u.username}".encode()).digest()
        return {"challenge_id": cid, "publicKey": {
            "challenge": _b64e(challenge),
            "rp": {"id": rp_id, "name": "IDEIA CERT DIGITAL"},
            "user": {"id": _b64e(user_handle), "name": u.username,
                     "displayName": u.nome or u.username},
            "pubKeyCredParams": [{"type": "public-key", "alg": -7},
                                 {"type": "public-key", "alg": -257}],
            "timeout": 120000, "attestation": "none",
            # Só o autenticador embutido NESTE aparelho; credencial não
            # descobrível evita passkey sincronizada de outro dispositivo.
            "hints": ["client-device"],
            "authenticatorSelection": {
                "authenticatorAttachment": "platform",
                "residentKey": "discouraged", "requireResidentKey": False,
                "userVerification": "required"},
            "excludeCredentials": [
                {"type": "public-key", "id": r.credential_id,
                 "transports": ["internal"]}
                for r in _webauthn_rows(s, u) if r.rp_id == rp_id],
        }}


@app.post("/api/auth/passkeys/register/verify", status_code=201)
def passkey_register_verify(body: PasskeyVerifyIn, request: Request,
                            authorization: str | None = Header(None)):
    sub = _auth_username(authorization)
    origin, rp_id = _webauthn_origin_rp(request)
    entry = _webauthn_take_challenge(body.challenge_id, "register")
    if (entry["username"], entry["origin"], entry["rp_id"]) != (sub, origin, rp_id):
        raise HTTPException(400, "Este pedido de cadastro não confere. Toque em cadastrar de novo.")
    try:
        credential = body.credential or {}
        response = credential.get("response") or {}
        client_data = _webauthn_b64(response.get("clientDataJSON") or "")
        _webauthn_client_data(client_data, "webauthn.create", entry["challenge"], origin)
        attestation, _end = _cbor_decode(_webauthn_b64(response.get("attestationObject") or ""))
        if not isinstance(attestation, dict) or attestation.get("fmt") != "none":
            raise ValueError("attestation")
        parsed = _webauthn_parse_auth_data(attestation.get("authData") or b"", rp_id, True)
        raw_id = _webauthn_b64(credential.get("rawId") or credential.get("id") or "")
        if raw_id != parsed["credential_id"]:
            raise ValueError("credential")
        algorithm, public = _webauthn_public_key(parsed["cose_key"])
    except Exception:
        raise HTTPException(422, "Não consegui cadastrar a digital/rosto deste aparelho. "
                                 "Confira se ele tem digital ou rosto cadastrado e tente "
                                 "de novo; a senha continua valendo.")
    with Session() as s:
        u = _usuario_ativo(s, sub)
        if not u:
            raise HTTPException(403, "Acesso bloqueado. Fale com a IDEIA TECNOLOGIA.")
        credential_id = _b64e(raw_id)
        row = s.query(WebAuthnCredential).filter_by(credential_id=credential_id).first()
        if row is not None and row.username != u.username:
            raise HTTPException(409, "Este aparelho já está cadastrado para outro login. "
                                     "Entre com a senha ou revogue o cadastro antigo.")
        transports = response.get("transports") or credential.get("transports") or []
        if not isinstance(transports, list):
            transports = []
        if row is None:
            row = WebAuthnCredential(credential_id=credential_id)
            s.add(row)
        row.username = u.username
        row.public_key = json.dumps(public)
        row.algorithm = algorithm
        row.sign_count = parsed["sign_count"]
        row.transports = ",".join(str(t)[:30] for t in transports[:8])
        row.device_name = (body.device_name or "Este aparelho").strip()[:120] or "Este aparelho"
        row.rp_id = rp_id
        row.pw_fingerprint = _pw_fingerprint(u)
        row.revoked_at = None
        audit(s, u.username, "cadastrou digital/rosto do aparelho")
        s.commit(); s.refresh(row)
        return {"ok": True, "credential": _webauthn_out(row, rp_id),
                "message": "Aparelho cadastrado! Da próxima vez, na tela de login, toque "
                           "em Entrar com digital / rosto, sem senha. A senha continua valendo."}


@app.delete("/api/auth/passkeys/{credential_db_id}")
def revoke_passkey(credential_db_id: int, authorization: str | None = Header(None)):
    sub = _auth_username(authorization)
    with Session() as s:
        row = s.get(WebAuthnCredential, credential_db_id)
        if row is None or row.revoked_at is not None or row.username != sub:
            raise HTTPException(404, "Aparelho não encontrado nesta conta.")
        row.revoked_at = datetime.now(timezone.utc)
        audit(s, sub, "revogou aparelho da digital/rosto")
        s.commit()
        return {"ok": True, "message": "Aparelho revogado. Ele não entra mais com "
                                       "digital/rosto; a senha continua valendo."}


def _passkey_rate_limit(request):
    ip = request.client.host if request.client else "?"
    now = time.time()
    login_fails[ip] = [t for t in login_fails[ip] if now - t < 900]
    if len(login_fails[ip]) >= 10:
        raise HTTPException(429, "Muitas tentativas. Aguarde 15 minutos ou entre com a senha.")
    return ip


@app.post("/api/auth/passkeys/login/options")
def passkey_login_options(body: PasskeyLoginIn, request: Request):
    _passkey_rate_limit(request)
    origin, rp_id = _webauthn_origin_rp(request)
    with Session() as s:
        u = _usuario_ativo(s, body.username)
        rows = [r for r in _webauthn_rows(s, u) if r.rp_id == rp_id] if u else []
        if not rows:
            raise HTTPException(404, "Nenhum aparelho com digital/rosto cadastrado para este "
                                     "usuário neste endereço. Entre com a senha uma vez e "
                                     "cadastre em Configurações → Digital / rosto neste aparelho.")
        cid, challenge = _webauthn_new_challenge("login", u.username, origin, rp_id)
        return {"challenge_id": cid, "publicKey": {
            "challenge": _b64e(challenge), "rpId": rp_id,
            "timeout": 120000, "userVerification": "required",
            "hints": ["client-device"],
            "allowCredentials": [
                {"type": "public-key", "id": r.credential_id,
                 "transports": ["internal"]} for r in rows],
        }}


@app.post("/api/auth/passkeys/login/verify")
def passkey_login_verify(body: PasskeyVerifyIn, request: Request):
    ip = _passkey_rate_limit(request)
    entry = _webauthn_take_challenge(body.challenge_id, "login")
    origin, rp_id = _webauthn_origin_rp(request)
    if (entry["origin"], entry["rp_id"]) != (origin, rp_id):
        raise HTTPException(400, "Este pedido de entrada não confere. Toque em Entrar com digital / rosto de novo.")
    with Session() as s:
        u = _usuario_ativo(s, entry["username"])
        if not u:
            login_fails[ip].append(time.time())
            raise HTTPException(401, "Não consegui confirmar a digital/rosto. Entre com a senha.")
        try:
            row = _webauthn_verify_assertion(s, u, origin, rp_id, entry, body.credential)
            parsed = {"sign_count": entry.get("_sign_count", 0)}
        except HTTPException:
            raise
        except Exception:
            login_fails[ip].append(time.time())
            raise HTTPException(401, "Não consegui confirmar a digital/rosto. Tente de novo ou entre com a senha.")
        row.sign_count = max(int(row.sign_count or 0), parsed["sign_count"])
        row.last_used_at = datetime.now(timezone.utc)
        audit(s, u.username, "login com digital/rosto")
        s.commit()
        return _login_payload(u)



# ---------- Chat MINHA IDEIA! (Rafael atende o cliente) ----------
# Regras do Renilson: Rafael responde SOMENTE sobre sistema/configuração/
# programação e uso; fora disso encaminha ao administrador sem responder o
# assunto. Pedido DENTRO do sistema, individual/configurável na conta do
# cliente, o Rafael PODE FAZER na hora (só naquela conta, sem afetar o todo
# nem outros clientes) e registra para o Renilson ser avisado. ERRO/BUG é
# reparo automático, SEM autorização do administrador: entra como 'reparo'
# e o Renilson é avisado do reparo (ao concluir, marca feita e o cliente é
# avisado). Autorização só para mudança de formulário/programação/coisa
# diferente ou que afete outros. Foto/print (botão +/📎) fica no banco,
# isolado por cliente/empresa; o Rafael confere formato/dimensões/tamanho
# e lê o texto do print (OCR português no aparelho do cliente).
# Nunca promete preço nem prazo; nunca pede senha/token/chave pelo chat;
# certificado daqui é PRIVADO, nunca ICP-Brasil e-CPF/e-CNPJ/A1/A3.
# Resposta automática local por regras (sem chave de IA externa, sem fingir
# humano). As rotas ficam antes do genérico /api/{resource}.

class IdeiaIn(BaseModel):
    texto: str = Field(default="", max_length=2000)
    anexo_nome: str = Field(default="", max_length=200)
    anexo_base64: str = Field(default="", max_length=4_300_000)
    anexo_ocr: str = Field(default="", max_length=12000)


# trecho compartilhado (CERT/Agenda/Central) — validação de foto/print
ANEXO_MAX_BYTES = 3 * 1024 * 1024  # 3 MB


def _erro_anexo(msg, code=400):
    raise HTTPException(code, msg)


def _dimensoes_imagem(data):
    """Magic bytes + dimensões reais de JPG/PNG/WebP (sem biblioteca externa).

    Extensão e tipo declarado não valem: quem manda é o conteúdo.
    Retorna (content_type, largura, altura)."""
    if not data:
        _erro_anexo("A foto/print veio vazia. Escolha a imagem de novo.")
    if len(data) > ANEXO_MAX_BYTES:
        _erro_anexo("Foto/print maior que 3 MB. Mande uma imagem menor "
                    "(JPG, PNG ou WebP até 3 MB).", 413)
    mime = largura = altura = None
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        if len(data) < 33 or data[12:16] != b"IHDR" or b"IDAT" not in data \
                or b"IEND" not in data[-32:]:
            _erro_anexo("Esse PNG parece cortado ou inválido. Mande o print de novo.")
        largura = int.from_bytes(data[16:20], "big")
        altura = int.from_bytes(data[20:24], "big")
        mime = "image/png"
    elif data.startswith(b"\xff\xd8\xff"):
        i = 2
        while i + 4 <= len(data):
            if data[i] != 0xFF:
                break
            marcador = data[i + 1]
            if marcador == 0xFF:  # preenchimento
                i += 1
                continue
            if marcador in (0xD8, 0xD9, 0x01) or 0xD0 <= marcador <= 0xD7:
                i += 2
                continue
            tamanho = int.from_bytes(data[i + 2:i + 4], "big")
            if tamanho < 2 or i + 2 + tamanho > len(data):
                break
            if marcador in (0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7,
                            0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF):
                altura = int.from_bytes(data[i + 5:i + 7], "big")
                largura = int.from_bytes(data[i + 7:i + 9], "big")
                break
            i += 2 + tamanho
        if not largura or not data.rstrip(b"\x00\r\n\t ").endswith(b"\xff\xd9"):
            _erro_anexo("Esse JPG parece cortado ou inválido. Mande a foto de novo.")
        mime = "image/jpeg"
    elif len(data) >= 21 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        tipo = data[12:16]
        if tipo == b"VP8X" and len(data) >= 30:
            largura = 1 + int.from_bytes(data[24:27], "little")
            altura = 1 + int.from_bytes(data[27:30], "little")
        elif tipo == b"VP8L" and len(data) >= 25 and data[20] == 0x2F:
            bits = int.from_bytes(data[21:25], "little")
            largura = (bits & 0x3FFF) + 1
            altura = ((bits >> 14) & 0x3FFF) + 1
        elif tipo == b"VP8 " and len(data) >= 30 and data[23:26] == b"\x9d\x01\x2a":
            largura = int.from_bytes(data[26:28], "little") & 0x3FFF
            altura = int.from_bytes(data[28:30], "little") & 0x3FFF
        if not largura:
            _erro_anexo("Esse WebP parece cortado ou inválido. Mande a imagem de novo.")
        mime = "image/webp"
    else:
        _erro_anexo("Só aceito foto/print em JPG, PNG ou WebP. "
                    "Esse arquivo não é uma dessas imagens.")
    if not (1 <= largura <= 12000 and 1 <= altura <= 12000) \
            or largura * altura > 60_000_000:
        _erro_anexo("Dimensões da imagem fora do aceito "
                    "(máximo 12000×12000). Mande um print menor.")
    return mime, largura, altura


def _decodificar_anexo(anexo_base64, anexo_nome):
    """Valida o anexo vindo do chat. None = sem anexo."""
    bruto = (anexo_base64 or "").strip()
    if not bruto:
        return None
    if bruto.startswith("data:"):
        cabeca, _, bruto = bruto.partition(",")
        if ";base64" not in cabeca:
            _erro_anexo("Foto/print inválida. Escolha a imagem de novo.")
    if len(bruto) > (ANEXO_MAX_BYTES * 4 // 3) + 1024:
        _erro_anexo("Foto/print maior que 3 MB. Mande uma imagem menor "
                    "(JPG, PNG ou WebP até 3 MB).", 413)
    try:
        data = base64.b64decode(bruto, validate=True)
    except Exception:
        _erro_anexo("Foto/print inválida. Escolha a imagem de novo.")
    mime, largura, altura = _dimensoes_imagem(data)
    ext = {"image/jpeg": "jpg", "image/png": "png", "image/webp": "webp"}[mime]
    nome = re.sub(r"[^A-Za-z0-9._-]+", "-",
                  (anexo_nome or "foto-print").split("/")[-1].split("\\")[-1])
    nome = nome.rsplit(".", 1)[0].strip(".-") or "foto-print"
    return {"data": data, "content_type": mime, "width": largura,
            "height": altura, "size": len(data),
            "filename": f"{nome[:100]}.{ext}"}


def _anexo_out(a):
    if not a:
        return None
    return {"id": a.id, "nome": a.filename, "tipo": a.content_type,
            "tamanho": a.size, "largura": a.width, "altura": a.height,
            "ocr_texto": getattr(a, "ocr_text", "") or "",
            "url": f"/api/minha-ideia/anexos/{a.id}"}


def _limpar_ocr(ocr):
    linhas = []
    for linha in re.split(r"[\r\n]+", ocr or ""):
        linha = re.sub(r"\s+", " ", linha).strip(" |•·")
        if len(linha) >= 3 and linha not in linhas:
            linhas.append(linha[:160])
    return linhas[:60]


_TELAS_PRINT = [
    (("assinatura eletronica", "assinar pdf", "confirmar biometria",
      "baixar pdf assinado", "consentimento", "selo com qr"),
     "a tela de Assinatura Eletrônica",
     "Escolha o certificado ativo, selecione o arquivo PDF, escreva o consentimento e toque em Confirmar biometria e assinar PDF; a digital/rosto é confirmada neste aparelho, sem guardar foto. O PDF assinado ganha a página do selo com QR Code e fica no histórico em Baixar PDF assinado."),
    (("certificados", "certificado ativo", "revogar", "renovar",
      "baixar pem", "pfx", "validade"),
     "a tela de Certificados",
     "Aí ficam seus certificados privados (nunca ICP-Brasil): PEM baixa o certificado público; PFX baixa com a chave privada, protegido pela senha que você cria ao baixar — nunca envie o PFX junto com essa senha. Renovar e Revogar ficam nos botões de cada certificado."),
    (("emissoes", "emitir certificado", "novo certificado", "titular",
      "finalidade", "algoritmo", "solicitacao"),
     "a tela de Emissões",
     "Preencha titular, empresa, CPF/CNPJ, e-mail, finalidade, tipo (todos privados), algoritmo e validade; operador emite com aprovação do administrador da conta e a solicitação pendente aparece na mesma tela."),
    (("verificar autenticidade", "link de verificacao", "sha-256",
      "serial", "autenticidade"),
     "a tela de verificação do selo/QR",
     "Quem recebe o PDF aponta a câmera para o QR e confere assinante, data/hora, serial e o SHA-256 do documento, sem precisar de login."),
    (("entrar", "login", "senha", "nao sou cliente", "demo"),
     "a tela de entrada/login",
     "Entre com seu e-mail e a senha que você criou (olhinho mostra a senha) ou toque em NÃO SOU CLIENTE para o DEMO de 14 dias. Não mande senha, token ou chave aqui no chat."),
]


def _analise_print(ocr):
    """Rafael lê o print pelo texto OCR (português, no aparelho do cliente)."""
    linhas = _limpar_ocr(ocr); texto = " ".join(linhas); t = _sem_acento(texto)
    tela = orientacao = ""; melhor = 0
    for chaves, nome, ajuda in _TELAS_PRINT:
        pontos = sum(1 for k in chaves if k in t)
        if pontos > melhor:
            melhor, tela, orientacao = pontos, nome, ajuda
    erro = any(k in t for k in ("erro", "travou", "nao funciona", "falha",
                                "nao abre", "tela branca", "nao salva",
                                "nao carrega", "invalid", "negado",
                                "deu errado", "algo deu errado"))
    trechos = [l for l in linhas if sum(c.isalpha() for c in l) >= 4][:6]
    return {"linhas": linhas, "texto": texto, "tela": tela,
            "orientacao": orientacao, "erro": erro, "trechos": trechos}


def _prefixo_anexo(anexo, ocr=""):
    fmt = {"image/jpeg": "JPG", "image/png": "PNG",
           "image/webp": "WebP"}[anexo["content_type"]]
    kb = max(1, round(anexo["size"] / 1024))
    a = _analise_print(ocr)
    if a["trechos"]:
        citados = "; ".join("“" + x + "”" for x in a["trechos"][:5])
        tela = f" Você está em {a['tela']}." if a["tela"] else ""
        return (f"👀 Li seu print ({fmt} {anexo['width']}×{anexo['height']}, {kb} KB). "
                f"Na imagem aparece: {citados}.{tela} ")
    return (f"📷 Recebi seu print ({fmt} {anexo['width']}×{anexo['height']}, {kb} KB), "
            "mas não consegui ler texto nele (foto sem texto, borrada ou "
            "leitura indisponível neste aparelho), então não vou fingir "
            "que li. O print ficou guardado para o administrador Renilson "
            "ver. Pelo seu texto: ")


class IdeiaDecisaoIn(BaseModel):
    status: str = Field(max_length=20)


def _ideia_out(i, anexo=None):
    return {"id": i.id, "texto": i.texto, "status": i.status, "anexo": _anexo_out(anexo),
            "resolucao": i.resolucao or "",
            "empresa": i.empresa or "", "nome": i.nome or "",
            "email": i.email or "", "whatsapp": i.whatsapp or "",
            "usuario": i.username or "", "user_id": i.user_id,
            "criada_em": i.created_at.isoformat() if i.created_at else "",
            "decidida_em": i.decided_at.isoformat() if i.decided_at else None,
            "decidida_por": i.decided_by or ""}


def _chat_out(m, anexo=None):
    return {"id": m.id, "user_id": m.user_id, "idea_id": m.idea_id,
            "sender": m.sender, "texto": m.texto, "tipo": m.tipo,
            "anexo": _anexo_out(anexo),
            "criada_em": m.created_at.isoformat() if m.created_at else ""}


def _anexos_por_mensagem(db, user_id=None):
    q = db.query(ClientChatAttachment)
    if user_id is not None:
        q = q.filter_by(user_id=user_id)
    return {a.message_id: a for a in q.all() if a.message_id}


def _anexos_por_ideia(db, user_id=None):
    q = db.query(ClientChatAttachment)
    if user_id is not None:
        q = q.filter_by(user_id=user_id)
    return {a.idea_id: a for a in q.all() if a.idea_id}


def _sem_acento(t):
    return "".join(c for c in unicodedata.normalize("NFKD", (t or "").lower())
                   if not unicodedata.combining(c))


def _mascarar_segredos(texto):
    """Nunca guardar senha/token/chave que o cliente cole no chat."""
    t = re.sub(r"APP_USR-[A-Za-z0-9\-_]+", "[token removido]", texto or "")
    t = re.sub(r"(?i)\b(senha|token|chave secreta|access token)\b\s*(é|eh|:|=)\s*\S+",
               r"\1 [removido]", t)
    return t


def _resposta_rafael(texto):
    """Rafael responde na hora dúvidas de uso e trata pedidos do cliente.

    Retorna (resposta, tipo, acao). tipo 'ideia' entra na caixa do
    administrador; acao ('tema', valor) é modificação individual que o
    Rafael executa na conta do próprio cliente e registra como feita.
    """
    t = _sem_acento(texto)
    def tem(*palavras):
        return any(p in t for p in palavras)
    contexto_sistema = tem(
        "sistema", "tela", "botao", "campo", "menu", "aba", "cadastro",
        "cadastrar", "certificado", "assinar", "assinatura", "pdf", "qr",
        "selo", "verificar", "biometria", "digital", "rosto", "pfx", "p12",
        "pem", "cer", "chave", "renovar", "revogar", "validade", "emitir",
        "emissao", "solicitacao", "empresa", "usuario", "permissao",
        "operador", "senha", "login", "entrar", "instalar", "aplicativo",
        "celular", "computador", "configuracao", "configurar", "programacao",
        "programar", "codigo", "plano", "preco", "valor", "mensalidade",
        "pagamento", "pagar", "pix", "boleto", "cartao", "mercado pago",
        "revenda", "parceiro", "comissao", "link", "teste", "demo", "prazo",
        "erro", "travou", "nao funciona", "nao abre", "bug", "api",
        "integracao", "relatorio", "auditoria", "tema", "cor", "interface",
        "icp", "e-cpf", "ecpf", "e-cnpj", "ecnpj", "a1", "a3", "crl",
        "ocsp", "csr", "titular", "documento", "whatsapp", "backup",
        "internet", "atualizar", "versao", "ideia", "melhoria", "mudar",
        "foto", "print", "anexo", "imagem", "formulario", "reparo",
        "consertar", "corrigir", "falha", "tela branca",
        "acrescentar", "melhorar", "conta", "bloqueado", "vencido")
    saudacao = t.strip() in ("oi", "ola", "bom dia", "boa tarde",
                             "boa noite", "oi rafael", "ola rafael",
                             "obrigado", "obrigada", "valeu")
    if not contexto_sistema and not saudacao:
        return ("Esse assunto fica fora do meu atendimento, que é somente "
                "o sistema, configuração, programação e uso. Encaminhei "
                "sua mensagem ao administrador Renilson, sem responder o "
                "assunto por aqui. Se for dúvida do sistema, pode "
                "perguntar que respondo na hora.", "ideia", None)
    # segredo colado no chat: nunca pedir, nunca guardar
    if tem("app_usr-", "minha senha e", "minha senha é", "senha:", "token:",
           "chave secreta e", "access token e"):
        return ("⚠️ Não mande senha, token nem chave por esta conversa — "
                "removi o que você colou do registro. Credencial só se "
                "cola dentro do sistema, no campo próprio, e só pelo "
                "administrador. Se era uma dúvida de configuração, me "
                "conte a tela que eu explico o passo a passo.",
                "duvida", None)
    # preço: nunca afirma nem promete; encaminha ao administrador
    if tem("quanto custa", "qual o preco", "qual preco", "preco do",
           "valor do plano", "valor do certificado", "mensalidade",
           "quanto vou pagar", "desconto", "promocao", "quanto e"):
        return ("Sobre valores eu não posso afirmar nem prometer nada por "
                "aqui. Registrei sua dúvida e encaminhei ao administrador "
                "Renilson, que responde nesta conversa.", "ideia", None)
    if tem("quando fica pronto", "qual o prazo", "prazo de entrega",
           "demora quanto", "vai fazer", "promete"):
        return ("Eu não posso prometer prazo nem mudança por aqui. "
                "Registro seu pedido e o administrador Renilson decide e "
                "autoriza. Você acompanha a resposta nesta conversa.",
                "ideia", None)
    # ICP-Brasil: privado nunca é oficial
    if tem("icp", "e-cpf", "ecpf", "e-cnpj", "ecnpj", "a1", "a3",
           "oficial", "governo", "receita federal", "sefaz", "gov.br"):
        return ("Importante: os certificados daqui são PRIVADOS, da PKI "
                "própria da IDEIA TECNOLOGIA — não são e-CPF, e-CNPJ, A1 "
                "ou A3 oficiais da ICP-Brasil e não substituem o "
                "certificado oficial quando ele é exigido. Servem para "
                "assinatura eletrônica e uso interno/corporativo entre "
                "as partes que aceitam. Se precisar do oficial, isso é "
                "com uma Autoridade Certificadora credenciada.",
                "duvida", None)
    # --- pedido individual/configurável: Rafael FAZ na conta do cliente ---
    quer_mudar = tem("quero", "gostaria", "muda", "mudar", "troca", "trocar",
                     "coloca", "colocar", "deixa", "deixar", "prefiro",
                     "pode", "poderia", "aplica", "aplicar")
    if re.search(r"\b(tema|cor|interface)\b", t) or \
            (quer_mudar and tem("verde", "escuro", "preto", "azul")):
        if tem("verde"):
            return ("Pronto! ✅ Apliquei o tema verde somente na sua "
                    "conta — os outros usuários, outros clientes e o "
                    "administrador continuam no padrão. Ficou registrado "
                    "para o administrador Renilson ser avisado do que foi "
                    "feito. Se quiser voltar, é só pedir aqui.",
                    "ideia", ("tema", "verde"))
        if tem("escuro", "preto", "dark", "noturno"):
            return ("Pronto! ✅ Apliquei o tema escuro somente na sua "
                    "conta — os outros usuários, outros clientes e o "
                    "administrador continuam no padrão. Ficou registrado "
                    "para o administrador Renilson ser avisado do que foi "
                    "feito. Se quiser voltar, é só pedir aqui.",
                    "ideia", ("tema", "escuro"))
        if tem("padrao", "original", "azul", "voltar", "normal"):
            return ("Pronto! ✅ Voltei sua conta ao tema padrão (azul), "
                    "somente na sua conta. Ficou registrado para o "
                    "administrador Renilson ser avisado do que foi feito.",
                    "ideia", ("tema", "padrao"))
        return ("Posso mudar o tema só da sua conta, sem afetar ninguém: "
                "verde, escuro ou voltar ao padrão azul. Qual você quer? "
                "É só escrever, por exemplo: \"quero o tema verde\".",
                "duvida", None)
    # mudança de formulário/programação/coisa diferente: só com autorização
    if tem("formulario", "programacao nova", "mudar a programacao",
           "alterar a programacao", "mudar o formulario",
           "alterar o formulario", "campo novo", "novo campo",
           "tela nova", "nova tela", "botao novo", "novo botao",
           "funcao nova", "nova funcao", "regra nova", "mudar a regra"):
        return ("Isso é mudança de formulário/programação/coisa diferente, "
                "então só pode ser feito depois que o administrador "
                "Renilson autorizar — fica aguardando o administrador Renilson "
                "autorizar, sem promessa de preço ou prazo. Erro/bug é "
                "diferente: reparo não precisa de autorização. Você "
                "acompanha aqui nesta conversa.", "ideia", None)
    # ERRO/BUG: reparo automático, sem autorização; Renilson é avisado
    if tem("erro", "bug", "travou", "nao funciona", "nao abre", "falha",
           "quebrou", "tela branca", "nao salva", "nao carrega", "caiu",
           "problema no sistema", "defeito"):
        return ("🔧 Isso é erro/bug: pela regra do Renilson, reparo não "
                "precisa de autorização do administrador. Já deixei em "
                "reparo automático e registrado para avisar o Renilson "
                "do reparo; quando concluir, você é avisado aqui nesta "
                "conversa. Se puder, conte em qual tela aconteceu e o "
                "que você fez antes — e pode mandar foto/print pelo "
                "botão + 📎.", "reparo", None)
    # pedido forte de mudança nova (código/estrutura): aguarda autorização
    if tem("quero um", "quero uma", "cria ", "criar ", "adiciona",
           "acrescenta", "falta um", "falta uma", "preciso de um",
           "preciso de uma", "seria bom", "gostaria de um",
           "gostaria de uma", "botao novo", "campo novo", "tela nova",
           "relatorio novo", "novo botao", "novo campo", "nova tela"):
        return ("Ideia registrada! ✅ Como ela mexe no sistema além da "
                "sua conta, fica aguardando o administrador Renilson "
                "autorizar — autorização é só para mudança de formulário/programação/coisa diferente; erro/bug é reparo automático. Eu não posso prometer a mudança, preço ou "
                "prazo. Pedido individual e configurável só da sua "
                "conta (como o tema da interface) eu faço na hora. Você "
                "acompanha a situação aqui nesta conversa.",
                "ideia", None)
    # --- dúvidas de uso do sistema ---
    if tem("assinar", "assinatura") and tem("pdf", "documento", "como",
                                            "onde", "arquivo"):
        return ("Para assinar um PDF: aba ✍️ Assinatura Eletrônica, "
                "escolha o certificado ativo, selecione o arquivo PDF, "
                "escreva o consentimento e toque em 🔐 Confirmar "
                "biometria e assinar PDF. A digital/rosto é confirmada "
                "neste aparelho (sem guardar foto). O PDF assinado ganha "
                "a página do selo com QR Code e fica em ⬇ Baixar PDF "
                "assinado, no histórico.", "duvida", None)
    if tem("biometria", "digital", "rosto", "passkey"):
        return ("A digital/rosto fica só neste aparelho — o sistema "
                "guarda apenas a chave pública, sem foto. Primeira vez: "
                "entre com e-mail e senha e cadastre em ⚙️ Configurações "
                "→ Digital / rosto neste aparelho. Depois dá para entrar "
                "sem senha e confirmar a assinatura do PDF com a "
                "biometria. A senha continua valendo sempre.",
                "duvida", None)
    if tem("qr", "selo", "verificar", "autenticidade", "link de verificacao"):
        return ("Cada assinatura gera um selo com QR Code e link de "
                "verificação: quem recebe o PDF aponta a câmera para o "
                "QR e confere assinante, data/hora, serial e o SHA-256 "
                "do documento, sem precisar de login. Na página do selo "
                "também dá para baixar o PDF assinado entrando no "
                "sistema neste aparelho.", "duvida", None)
    if tem("pfx", "p12", "pem", "cer", "baixar certificado", "exportar",
           "chave privada"):
        return ("Na aba 📜 Certificados: ⬇ PEM baixa o certificado "
                "público, que pode ser compartilhado. PFX baixa o "
                "certificado com a chave privada, protegido pela senha "
                "que você cria ao baixar — nunca envie o PFX junto com "
                "essa senha para ninguém.", "duvida", None)
    if tem("emitir", "emissao", "novo certificado", "criar certificado",
           "solicitacao", "aprovacao"):
        return ("Emitir é em ➕ Emissões: titular, empresa, CPF/CNPJ, "
                "e-mail, finalidade, tipo (pessoal/empresarial/servidor/"
                "autenticação/assinatura — todos privados), algoritmo e "
                "validade. Operador emite com aprovação do administrador "
                "da conta; a solicitação pendente aparece na mesma tela.",
                "duvida", None)
    if tem("renovar", "revogar", "vencido", "validade", "crl", "ocsp"):
        return ("Renovar e revogar ficam na aba 📜 Certificados, nos "
                "botões de cada certificado (🔄 renova, Revogar cancela "
                "com motivo). A revogação atualiza CRL e OCSP na hora, e "
                "a verificação pelo QR passa a mostrar o certificado "
                "como revogado.", "duvida", None)
    if tem("revenda", "parceiro", "comissao", "indicar", "link de venda"):
        return ("O link de revenda é criado pelo administrador no "
                "Dashboard: parceiro com nome, e-mail, WhatsApp e "
                "comissão. O cliente indicado preenche os dados, cria "
                "login e senha e paga pelo Mercado Pago; confirmado o "
                "pagamento, a conta libera automático e a comissão fica "
                "registrada para repasse via Pix manual. Quer ser "
                "parceiro ou mudar sua comissão? Registro e encaminho "
                "ao administrador Renilson.", "duvida", None)
    if tem("plano", "pagamento", "pagar", "pix", "boleto", "cartao",
           "mercado pago", "teste", "demo", "vencido", "liberar"):
        return ("Seu plano e o pagamento ficam em 💳 Meu plano: Pix, "
                "cartão ou boleto pelo Mercado Pago, e a liberação é "
                "automática após a confirmação. Sobre valores eu não "
                "afirmo nada por aqui — dúvida de valor eu registro e "
                "encaminho ao administrador Renilson. Nunca cole token "
                "ou chave nesta conversa.", "duvida", None)
    if tem("configurar", "configuracao", "programar", "programacao",
           "codigo", "api", "integracao", "usuario", "permissao",
           "operador", "equipe"):
        return ("Posso ajudar na configuração e no uso: usuários e "
                "permissões ficam em 👥 Usuários e Permissões; chave de "
                "API de integração e digital/rosto ficam em ⚙️ "
                "Configurações; Mercado Pago é configuração só do "
                "administrador, colada dentro do sistema (nunca aqui no "
                "chat). Mudança de programação que afete o sistema todo "
                "eu registro e só é feita depois que o administrador "
                "Renilson autoriza, sem promessa de preço ou prazo.",
                "duvida", None)
    if tem("senha", "esqueci", "login", "entrar", "bloqueado"):
        return ("Entre com seu e-mail e a senha que você criou (10+ "
                "caracteres, letras e números). Depois de entrar, em "
                "⚙️ Configurações dá para cadastrar digital/rosto deste "
                "aparelho e entrar sem digitar a senha. Nunca mande sua "
                "senha por esta conversa. Conta bloqueada ou senha "
                "perdida: registro aqui e o administrador Renilson "
                "resolve.", "duvida", None)
    if tem("instalar", "area de trabalho", "atalho", "celular",
           "aplicativo", "tela inicial"):
        return ("Toque em 📲 Adicionar à área de trabalho na tela de "
                "login (ou em ⚙️ Configurações): o ícone IDEIA CERT "
                "fica na tela do celular/computador e abre o sistema "
                "direto, com o mesmo login.", "duvida", None)
    if tem("relatorio", "auditoria", "historico"):
        return ("Em 📊 Relatórios ficam os números da sua conta e a "
                "auditoria das ações. O histórico de assinaturas, com "
                "⬇ Baixar PDF assinado, fica na aba ✍️ Assinatura "
                "Eletrônica.", "duvida", None)
    if tem("obrigado", "valeu", "muito bom", "gostei", "parabens"):
        return ("Que bom! Qualquer dúvida de uso ou ideia de melhoria, "
                "escreva ou fale aqui que eu respondo na hora. Pedido "
                "individual da sua conta eu mesmo faço; o que mexer no "
                "sistema todo aguarda o administrador Renilson.",
                "duvida", None)
    if saudacao or tem("quem e voce", "seu nome"):
        return ("Olá! Eu sou o Rafael. Posso tirar dúvidas de uso do "
                "IDEIA CERT DIGITAL (certificado privado, assinar PDF, "
                "biometria, QR de verificação, revenda) e registrar "
                "suas ideias. Pedido individual da sua conta eu faço na "
                "hora; mudança que afete o sistema todo só depois que o "
                "administrador Renilson autoriza.", "duvida", None)
    # pedido de mudança / ideia nova: código/estrutura/outros = aguarda
    if tem("quero", "gostaria", "cria", "criar", "adiciona", "acrescenta",
           "coloca", "muda", "altera", "melhora", "botao", "campo",
           "tela nova", "relatorio novo", "ideia", "sugestao", "preciso de",
           "falta um", "falta uma", "seria bom", "poderia"):
        return ("Ideia registrada! ✅ Como ela mexe no sistema além da "
                "sua conta, fica aguardando o administrador Renilson "
                "autorizar — autorização é só para mudança de formulário/programação/coisa diferente; erro/bug é reparo automático. Eu não posso prometer a mudança, preço ou "
                "prazo. Pedido individual e configurável só da sua "
                "conta (como o tema da interface) eu faço na hora. Você "
                "acompanha a situação aqui nesta conversa.",
                "ideia", None)
    if "?" in texto or tem("como", "onde", "qual", "quando", "posso"):
        return ("Registrei e encaminhei ao administrador Renilson. Meu "
                "atendimento é somente sistema, configuração, "
                "programação e uso; se puder, diga em qual tela você "
                "está (certificados, assinatura, plano…) que eu explico "
                "o passo a passo.", "ideia", None)
    return ("Encaminhei sua mensagem ao administrador Renilson. Meu "
            "atendimento é somente sistema, configuração, programação e "
            "uso; dúvida de tela eu respondo na hora, pedido individual "
            "da sua conta eu faço, e mudança no sistema todo aguarda a "
            "autorização dele.", "ideia", None)


def _registrar_chat(db, user, texto, anexo=None, ocr=""):
    """Grava mensagem do cliente + resposta imediata do Rafael.

    Pedido individual executável é aplicado só na conta do cliente e a
    ideia nasce 'feita' com a resolução, para o Renilson ser avisado do
    que foi feito. Erro/bug nasce 'reparo' (reparo automático, sem
    autorização, Renilson avisado). Mudança de formulário/programação/
    coisa diferente nasce 'pendente' aguardando autorização. Foto/print
    fica no banco ligado à mensagem e à ideia; o Rafael lê o texto do
    print (OCR português no aparelho, segredos mascarados) e responde
    pelo que está na tela; sem texto legível, diz que não leu.
    """
    texto_original = (texto or "").strip()
    texto_limpo = _mascarar_segredos(texto_original)
    ocr = _mascarar_segredos((ocr or "").strip())[:12000] if anexo else ""
    analise = _analise_print(ocr) if anexo else None
    if anexo and len(texto_limpo) < 3:
        texto_limpo = "📷 Foto/print anexado (sem texto)."
        if analise["erro"]:
            resposta = (_prefixo_anexo(anexo, ocr) +
                        "🔧 Pelo texto do print isso é erro/bug: reparo automático, "
                        "sem autorização do administrador. Já registrei em reparo e o "
                        "Renilson é avisado; quando concluir, você é avisado aqui.")
            tipo, acao = "reparo", None
        elif analise["tela"]:
            resposta = (_prefixo_anexo(anexo, ocr) + analise["orientacao"] +
                        " Se travar em algum botão dessa tela, me diga qual que eu resolvo com você.")
            tipo, acao = "duvida", None
        elif analise["trechos"]:
            resposta = (_prefixo_anexo(anexo, ocr) +
                        "Me diga o que você quer fazer nessa tela (ou o que deu errado) "
                        "que eu respondo pelo que está no print. O administrador Renilson também pode ver a imagem.")
            tipo, acao = "duvida", None
        else:
            resposta = (_prefixo_anexo(anexo, ocr) +
                        "me conte em qual tela você está e o que aconteceu "
                        "(erro, dúvida ou ideia). Registrei como pendente "
                        "para o administrador Renilson ver a imagem e "
                        "decidir; se for erro/bug, é reparo automático sem "
                        "autorização.")
            tipo, acao = "ideia", None
    else:
        resposta, tipo, acao = _resposta_rafael(texto_limpo)
        if anexo:
            resposta = _prefixo_anexo(anexo, ocr) + resposta
            if analise["orientacao"] and tipo == "duvida":
                resposta += " " + analise["orientacao"]
            if analise["erro"] and tipo == "duvida":
                resposta += (" No print também aparece sinal de erro: se travou, "
                             "me confirme que deixo em reparo automático sem autorização.")
            if tipo == "duvida":
                resposta += (" Guardei o print e registrei para o "
                             "administrador Renilson ver a imagem.")
    ideia = None
    if tipo in ("ideia", "reparo") or anexo:
        comp = db.query(Company).get(user.company_id) if user.company_id else None
        ideia = ClientIdea(
            user_id=user.id, company_id=user.company_id or 0,
            username=user.username, nome=user.nome or "",
            empresa=(comp.nome if comp else "IDEIA TECNOLOGIA"),
            email=(comp.email if comp else user.username),
            whatsapp=(comp.whatsapp if comp else ""),
            texto=texto_limpo, status="pendente")
        if acao and acao[0] == "tema":
            user.theme = acao[1]  # só a conta de quem pediu
            ideia.status = "feita"
            ideia.resolucao = (f"Rafael aplicou o tema '{acao[1]}' somente "
                               f"na conta de {user.username}, sem afetar "
                               "outros usuários/clientes. Avisar Renilson.")
            ideia.decided_at = now(); ideia.decided_by = "Rafael (automático)"
        elif tipo == "reparo":
            ideia.status = "reparo"
            ideia.resolucao = ("Reparo automático de erro/bug pela regra "
                               "do Renilson: não precisa autorização do "
                               "administrador. Avisar Renilson do reparo; "
                               "ao concluir, marcar feita e avisar o cliente."
                               + (" Com foto/print anexado." if anexo else ""))
        db.add(ideia); db.flush()
    msg_cliente = ClientChatMessage(
        user_id=user.id, company_id=user.company_id or 0,
        idea_id=ideia.id if ideia else None, sender="cliente",
        texto=texto_limpo, tipo=tipo)
    msg_rafael = ClientChatMessage(
        user_id=user.id, company_id=user.company_id or 0,
        idea_id=ideia.id if ideia else None, sender="rafael",
        texto=resposta, tipo="resposta")
    db.add_all([msg_cliente, msg_rafael]); db.flush()
    anexo_row = None
    if anexo:
        anexo_row = ClientChatAttachment(
            user_id=user.id, company_id=user.company_id or 0,
            message_id=msg_cliente.id,
            idea_id=ideia.id if ideia else None,
            filename=anexo["filename"], content_type=anexo["content_type"],
            size=anexo["size"], width=anexo["width"],
            height=anexo["height"], data=anexo["data"], ocr_text=ocr)
        db.add(anexo_row); db.flush()
    return ideia, msg_cliente, msg_rafael, tipo, anexo_row


@app.post("/api/minha-ideia", status_code=201)
def enviar_minha_ideia(body: IdeiaIn, authorization: str = Header(default="")):
    """Chat MINHA IDEIA!: Rafael responde na hora; ideia vai p/ a caixa."""
    db, user = current_user(authorization)
    if user.role == "plataforma":
        db.close()
        raise HTTPException(403, "O administrador vê as ideias na caixa de ideias.")
    if len(body.texto.strip()) < 3 and not body.anexo_base64.strip():
        db.close()
        raise HTTPException(400, "Escreva, fale ou anexe uma foto/print primeiro.")
    try:
        anexo = _decodificar_anexo(body.anexo_base64, body.anexo_nome)
    except HTTPException:
        db.close(); raise
    ideia, msg_c, msg_r, tipo, anexo_row = _registrar_chat(
        db, user, body.texto, anexo, body.anexo_ocr)
    audit(db, user.username,
          f"cliente chat MINHA IDEIA ({tipo}"
          + (f"/{ideia.status}" if ideia else "") + ")")
    tema = getattr(user, "theme", None) or "padrao"
    db.commit()
    out = {"ok": True, "tipo": tipo, "tema": tema,
           "anexo": _anexo_out(anexo_row),
           "ideia": _ideia_out(ideia, anexo_row) if ideia else None,
           "mensagens": [_chat_out(msg_c, anexo_row), _chat_out(msg_r)],
           "resposta": msg_r.texto, "message": msg_r.texto}
    db.close(); return out


@app.get("/api/minha-ideia")
def minhas_ideias(authorization: str = Header(default="")):
    db, user = current_user(authorization)
    itens = (db.query(ClientIdea).filter_by(user_id=user.id)
             .order_by(ClientIdea.id.desc()).limit(50).all())
    msgs = (db.query(ClientChatMessage).filter_by(user_id=user.id)
            .order_by(ClientChatMessage.id.asc()).limit(300).all())
    por_msg = _anexos_por_mensagem(db, user.id)
    por_ideia = _anexos_por_ideia(db, user.id)
    out = {"items": [_ideia_out(i, por_ideia.get(i.id)) for i in itens],
           "mensagens": [_chat_out(m, por_msg.get(m.id)) for m in msgs],
           "tema": getattr(user, "theme", None) or "padrao"}
    db.close(); return out


@app.get("/api/minha-ideia/anexos/{anexo_id}")
def ver_anexo_chat(anexo_id: int, authorization: str = Header(default="")):
    """Foto/print do chat: só o dono da conversa ou o administrador."""
    db, user = current_user(authorization)
    a = db.query(ClientChatAttachment).filter_by(id=anexo_id).first()
    if not a:
        db.close(); raise HTTPException(404, "Anexo não encontrado.")
    if user.role != "plataforma" and a.user_id != user.id:
        db.close()
        raise HTTPException(403, "Essa foto/print é de outra conversa.")
    data, mime, nome = a.data, a.content_type, a.filename
    db.close()
    return Response(content=data, media_type=mime, headers={
        "Content-Disposition": f'inline; filename="{nome}"',
        "X-Content-Type-Options": "nosniff",
        "Cache-Control": "private, no-store"})


def _require_plataforma(db, user, msg):
    if user.role != "plataforma":
        db.close(); raise HTTPException(403, msg)


@app.get("/api-admin/ideias")
def caixa_ideias(authorization: str = Header(default="")):
    db, user = current_user(authorization)
    _require_plataforma(db, user, "A caixa de ideias é só do administrador.")
    itens = (db.query(ClientIdea)
             .order_by(ClientIdea.id.desc()).limit(200).all())
    msgs = (db.query(ClientChatMessage)
            .order_by(ClientChatMessage.id.asc()).limit(1000).all())
    por_msg = _anexos_por_mensagem(db)
    por_ideia = _anexos_por_ideia(db)
    conversas = {}
    for m in msgs:
        conversas.setdefault(m.user_id, []).append(_chat_out(m, por_msg.get(m.id)))
    out = {"items": [_ideia_out(i, por_ideia.get(i.id)) for i in itens],
           "conversas": conversas,
           "pendentes": sum(1 for i in itens if i.status == "pendente"),
           "reparos": sum(1 for i in itens if i.status == "reparo"),
           "feitas": sum(1 for i in itens if i.status == "feita")}
    db.close(); return out


@app.post("/api-admin/ideias/{user_id}/responder", status_code=201)
def responder_cliente(user_id: int, body: IdeiaIn,
                      authorization: str = Header(default="")):
    """Administrador responde na conversa; cliente vê no chat dele."""
    db, user = current_user(authorization)
    _require_plataforma(db, user, "Só o administrador responde nesta conversa.")
    dono = db.query(User).filter_by(id=user_id).first()
    if not dono:
        db.close(); raise HTTPException(404, "Cliente não encontrado.")
    msg = ClientChatMessage(user_id=dono.id, company_id=dono.company_id or 0,
                            sender="admin",
                            texto=_mascarar_segredos(body.texto.strip()),
                            tipo="resposta")
    db.add(msg); db.flush()
    audit(db, user.username, f"admin respondeu cliente #{user_id} (MINHA IDEIA)")
    db.commit()
    out = {"ok": True, "mensagem": _chat_out(msg)}
    db.close(); return out


@app.patch("/api-admin/ideias/{ideia_id}")
def decidir_ideia(ideia_id: int, body: IdeiaDecisaoIn,
                  authorization: str = Header(default="")):
    db, user = current_user(authorization)
    _require_plataforma(db, user, "Só o administrador aprova ou recusa ideias.")
    if body.status not in ("aprovada", "recusada", "pendente", "feita", "reparo"):
        db.close(); raise HTTPException(400, "Situação inválida.")
    ideia = db.query(ClientIdea).filter_by(id=ideia_id).first()
    if not ideia:
        db.close(); raise HTTPException(404, "Ideia não encontrada.")
    ideia.status = body.status
    ideia.decided_at = now() if body.status != "pendente" else None
    ideia.decided_by = user.username if body.status != "pendente" else ""
    if body.status in ("aprovada", "recusada", "feita"):
        texto_ideia = _sem_acento(ideia.texto or "")
        dono = db.query(User).filter_by(id=ideia.user_id).first()
        # Modificação individual aprovada: vale só para a conta que pediu,
        # nunca para o sistema todo, outros clientes ou o administrador.
        tema = None
        if "verde" in texto_ideia:
            tema = "verde"
        elif "escuro" in texto_ideia or "preto" in texto_ideia:
            tema = "escuro"
        if body.status in ("aprovada", "feita") and tema and dono \
                and dono.role != "plataforma" \
                and any(w in texto_ideia for w in ("cor", "interface", "tema")):
            dono.theme = tema
            ideia.resolucao = (f"Tema '{tema}' aplicado somente na conta "
                               f"de {dono.username}.")
            aviso = ("Sua ideia foi aprovada pelo administrador Renilson "
                     f"e já foi aplicada: a interface ficou no tema "
                     f"{tema} somente na sua conta. Os outros usuários e "
                     "o administrador continuam no padrão.")
        else:
            aviso = ("Sua ideia foi aprovada pelo administrador Renilson. "
                     "Ele combina os próximos passos com você."
                     if body.status == "aprovada" else
                     "✅ Reparo/pedido feito! O administrador Renilson "
                     "foi avisado e concluiu. Confira na sua conta e, "
                     "se continuar, mande foto/print pelo botão + 📎."
                     if body.status == "feita" else
                     "Sua ideia foi analisada e não foi aprovada desta "
                     "vez pelo administrador Renilson. Obrigado por "
                     "enviar!")
        db.add(ClientChatMessage(user_id=ideia.user_id,
                                 company_id=ideia.company_id or 0,
                                 idea_id=ideia.id, sender="admin",
                                 texto=aviso, tipo="resposta"))
    audit(db, user.username, f"ideia #{ideia_id} {body.status}")
    db.commit()
    out = {"ok": True, "ideia": _ideia_out(ideia)}
    db.close(); return out


@app.get("/api-vigia/ideias")
def vigia_ideias(x_vigia_token: str = Header(default="")):
    """Vigia do chat principal: ideias novas (pendentes e feitas pelo
    Rafael) sem e-mail/WhatsApp. Só com o token do vigia (env do Render);
    sem token configurado, o endereço não existe."""
    esperado = os.environ.get("VIGIA_IDEIAS_TOKEN", "")
    if not esperado or not hmac.compare_digest(x_vigia_token, esperado):
        raise HTTPException(404, "Não encontrado.")
    db = Session()
    itens = (db.query(ClientIdea)
             .filter(ClientIdea.status.in_(("pendente", "feita", "reparo")))
             .order_by(ClientIdea.id.asc()).limit(200).all())
    por_ideia = _anexos_por_ideia(db)
    out = {"items": [{"id": i.id, "status": i.status, "empresa": i.empresa,
                      "nome": i.nome, "texto": i.texto,
                      "anexo": _anexo_out(por_ideia.get(i.id)),
                      "resolucao": i.resolucao or "",
                      "criada_em": i.created_at.isoformat() if i.created_at else ""}
                     for i in itens]}
    db.close(); return out


# ---------- Aplicativo na tela (PWA): adicionar à área de trabalho ----------
@app.get("/api/{resource}")
def listar(resource: str, authorization: str = Header(default="")):
    if resource not in RESOURCES:
        raise HTTPException(404, "Não encontrado.")
    db, user = current_user(authorization)
    model, fields = RESOURCES[resource]
    q = db.query(model)
    if resource == "empresas" and user.role != "plataforma":
        q = q.filter_by(id=user.company_id)
    if resource == "usuarios" and user.role != "plataforma":
        q = q.filter_by(company_id=user.company_id)
    if resource == "revendedores" and user.role != "plataforma":
        db.close(); raise HTTPException(403, "Revendedores são da plataforma IDEIA.")
    out = []
    for r in q.order_by(model.id.desc()).limit(300).all():
        item = {"id": r.id}
        for f in fields:
            item[f] = getattr(r, f)
        if resource == "usuarios":
            item.update({"username": r.username, "company_id": r.company_id})
        if resource == "empresas":
            item.update({"teste_ate": aware(r.trial_expires_at).strftime("%d/%m/%Y") if r.trial_expires_at else None,
                         "pago_ate": aware(r.paid_until).strftime("%d/%m/%Y") if r.paid_until else None,
                         "certificados": db.query(Cert).filter_by(company_id=r.id).count()})
        out.append(item)
    db.close(); return out


@app.post("/api/{resource}")
def criar(resource: str, body: dict, authorization: str = Header(default="")):
    if resource not in RESOURCES:
        raise HTTPException(404, "Não encontrado.")
    db, user = current_user(authorization)
    if user.role not in ("plataforma", "admin"):
        db.close(); raise HTTPException(403, "Só administrador cadastra.")
    model, fields = RESOURCES[resource]
    if resource == "empresas" and user.role != "plataforma":
        db.close(); raise HTTPException(403, "Empresas são cadastradas pela plataforma ou pelo cadastro de teste.")
    if resource == "revendedores":
        db.close(); raise HTTPException(403, "Parceiro de revenda é criado no Dashboard, pelo administrador.")
    if resource == "usuarios":
        email = (body.get("email") or "").strip().lower()
        senha = body.get("senha") or ""
        if "@" not in email or len(senha) < 10:
            db.close(); raise HTTPException(400, "E-mail válido e senha com pelo menos 10 caracteres.")
        if db.query(User).filter_by(username=email).first():
            db.close(); raise HTTPException(400, "Este e-mail já tem conta.")
        cid = int(body.get("company_id") or user.company_id) if user.role == "plataforma" else user.company_id
        row = User(username=email, nome=body.get("nome", ""), role=body.get("role", "operador"),
                   company_id=cid, password_hash=hash_pw(senha))
    else:
        row = model(**{f: body[f] for f in fields if f in body})
        if resource == "empresas":
            row.trial_expires_at = now() + timedelta(days=7)
    db.add(row); audit(db, user.username, f"Cadastro em {resource}"); db.commit()
    out = {"id": row.id}; db.close(); return out


@app.put("/api/{resource}/{rid}")
def editar(resource: str, rid: int, body: dict, authorization: str = Header(default="")):
    if resource not in RESOURCES:
        raise HTTPException(404, "Não encontrado.")
    db, user = current_user(authorization)
    if user.role not in ("plataforma", "admin"):
        db.close(); raise HTTPException(403, "Só administrador altera.")
    model, fields = RESOURCES[resource]
    row = db.query(model).get(rid)
    if not row or (user.role != "plataforma" and resource == "usuarios" and row.company_id != user.company_id) \
            or (user.role != "plataforma" and resource != "usuarios"):
        db.close(); raise HTTPException(404, "Registro não encontrado.")
    for f in fields:
        if f in body:
            setattr(row, f, body[f])
    if resource == "empresas" and body.get("dar_dias"):
        base = max(aware(row.paid_until) or now(), now())
        row.paid_until = base + timedelta(days=int(body["dar_dias"]))
    audit(db, user.username, f"Alteração em {resource} #{rid}"); db.commit(); db.close()
    return {"ok": True}



@app.get("/manifest.webmanifest")
def manifest():
    data = {"name": "IDEIA CERT DIGITAL", "short_name": "IDEIA CERT",
            "description": "IDEIA CERT DIGITAL — Segurança, identidade e confiança digital. PKI privada da IDEIA TECNOLOGIA.",
            "lang": "pt-BR", "start_url": "/", "scope": "/",
            "display": "standalone", "background_color": "#04122b",
            "theme_color": "#04122b",
            "icons": [{"src": "/icon-192.png", "sizes": "192x192", "type": "image/png", "purpose": "any"},
                      {"src": "/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any"},
                      {"src": "/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "maskable"}]}
    return Response(json.dumps(data, ensure_ascii=False),
                    media_type="application/manifest+json")


@app.get("/sw.js")
def service_worker():
    js = ("const C='ideia-cert-v" + VERSAO + "';"
          "self.addEventListener('install',e=>{self.skipWaiting()});"
          "self.addEventListener('activate',e=>{e.waitUntil(caches.keys().then(ks=>"
          "Promise.all(ks.filter(k=>k!==C).map(k=>caches.delete(k)))).then(()=>self.clients.claim()))});"
          "self.addEventListener('fetch',e=>{const u=new URL(e.request.url);"
          "if(e.request.method!=='GET'||u.origin!==location.origin||u.pathname.startsWith('/api'))return;"
          "e.respondWith(fetch(e.request).then(r=>{const cp=r.clone();"
          "caches.open(C).then(c=>c.put(e.request,cp));return r})"
          ".catch(()=>caches.match(e.request)))})")
    return Response(js, media_type="application/javascript")


@app.get("/icon-192.png")
def icon_192():
    from app.icons import icon_bytes
    return Response(icon_bytes("icon-192.png"), media_type="image/png")


@app.get("/icon-512.png")
def icon_512():
    from app.icons import icon_bytes
    return Response(icon_bytes("icon-512.png"), media_type="image/png")


@app.get("/apple-touch-icon.png")
def apple_touch_icon():
    from app.icons import icon_bytes
    return Response(icon_bytes("apple-touch-icon.png"), media_type="image/png")


@app.get("/health")
def health():
    return {"ok": True, "sistema": "IDEIA CERT DIGITAL", "versao": VERSAO,
            "whatsapp_automatico": WHATSAPP_AUTOMATICO,
            "whatsapp_status": WHATSAPP_STATUS}


@app.get("/verificar/{code}", response_class=HTMLResponse)
def verificar_page(code: str):
    return HTMLResponse(f"""<!doctype html><html lang="pt-BR"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Verificar assinatura — IDEIA CERT DIGITAL</title>
<body style="font-family:system-ui;background:#071a33;color:#fff;margin:0;padding:24px">
<div style="max-width:560px;margin:auto;background:#0d2a52;border-radius:18px;padding:24px">
<h1 style="font-size:22px">🛡️ IDEIA CERT DIGITAL</h1><p>Verificação de assinatura eletrônica privada</p>
<div id="r">Consultando…</div>
<p><button id="dl" onclick="baixar()" style="background:#f97316;color:#fff;border:0;border-radius:12px;padding:14px 20px;font-size:16px;font-weight:700;width:100%;cursor:pointer">⬇ Baixar PDF assinado</button></p>
<p id="dlmsg" style="font-size:13px"></p>
<p style="color:#ffb26b;font-size:13px">{AVISO}</p></div>
<script>fetch('/api-public/verificar/{code}').then(r=>r.json()).then(d=>{{
document.getElementById('r').innerHTML=d.detail?('<p>'+d.detail+'</p>'):
('<p><b>Arquivo:</b> '+d.arquivo+'</p><p><b>Assinante:</b> '+d.assinante+'</p>'+
'<p><b>Data/hora:</b> '+d.data_hora+'</p><p><b>Serial:</b> '+d.serial+'</p>'+
'<p><b>Certificado:</b> '+d.certificado_status+'</p>'+(d.biometria?'<p><b>Biometria:</b> '+d.biometria+' confirmada ao assinar</p>':'')+'<p style="word-break:break-all"><b>SHA-256:</b> '+d.sha256+'</p>');
}});
async function baixar(){{
 const t=localStorage.getItem('icd_token')||'';
 if(!t){{document.getElementById('dlmsg').innerHTML='Entre no sistema neste aparelho para baixar: <a style="color:#ffb26b" href="/">abrir o IDEIA CERT DIGITAL</a> e depois volte a esta página.';return}}
 const r=await fetch('/api/assinaturas/{code}/pdf',{{headers:{{Authorization:'Bearer '+t}}}});
 if(!r.ok){{document.getElementById('dlmsg').textContent='Não foi possível baixar (sessão expirada ou assinatura de outra empresa). Entre de novo no sistema e tente outra vez.';return}}
 const b=await r.blob();const a=document.createElement('a');
 a.href=URL.createObjectURL(b);
 a.download=(r.headers.get('Content-Disposition')||'').split('filename=')[1]?.replace(/"/g,'')||'assinado.pdf';
 a.click();setTimeout(()=>URL.revokeObjectURL(a.href),4000);
 document.getElementById('dlmsg').textContent='Download iniciado.'}}
</script></body></html>""")


@app.get("/revenda/{code}", response_class=HTMLResponse)
def revenda_page(code: str):
    return FileResponse(BASE / "static" / "index.html")


@app.get("/", response_class=HTMLResponse)
def index():
    return FileResponse(BASE / "static" / "index.html")
