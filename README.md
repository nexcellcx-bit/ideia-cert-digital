## Versão 1.7.2 — segurança WhatsApp
Kill-switch fixo no código (`WHATSAPP_AUTOMATICO=False`, sem variável para religar). Este sistema nunca teve envio automático, QR de conexão, bot ou conector não-oficial de WhatsApp — só o campo WhatsApp do cadastro e o botão manual wa.me do parceiro (quem envia é o usuário). Status: WhatsApp desconectado por segurança — somente conexão oficial; compartilhe manualmente. O QR existente é o selo de verificação da assinatura. `/health` expõe `whatsapp_automatico:false`.

# IDEIA CERT DIGITAL — IDEIA TECNOLOGIA
**Segurança, identidade e confiança digital.**

Plataforma SaaS de **PKI privada**: certificados X.509 reais emitidos por
autoridade certificadora própria (raiz + intermediária), RSA 3072 e
ECDSA P-256, emissão direta ou via CSR, aprovação de emissão, renovação,
revogação com **CRL** (`/pki/crl.pem`) e **OCSP** (`POST /ocsp`),
exportação PEM/CER/cadeia/PFX/P12, assinatura eletrônica de PDF com
confirmação obrigatória de digital/rosto do aparelho (WebAuthn, sem foto
nem reconhecimento facial), página do selo com QR Code impresso de
verificação pública por link + QR Code, empresas isoladas, usuários e
perfis, MFA (TOTP), auditoria, planos com limite de certificados,
cobrança Mercado Pago (Pix/cartão/boleto, webhook assinado, liberação
automática) e API de integração (`X-API-Key`) para Drogaria Pro,
Oficina Pro, DJ Acabamentos e SYDE.

## ⚠️ Não é ICP-Brasil
Os certificados são **privados** (uso interno/corporativo e entre as
partes que confiam nesta PKI). **Não são e-CPF, e-CNPJ, A1 ou A3
oficiais** e não têm a presunção legal da ICP-Brasil. Isso é dito na
tela, no assunto e na política de cada certificado. Certificados
oficiais só no módulo futuro, mediante parceria credenciada autorizada.

## Segurança / produção
- Chaves da AC e chaves geradas no servidor: cifradas (Fernet) com chave
  derivada de `SECRET_KEY`. Senhas PBKDF2, token assinado, rate limit,
  headers de segurança, isolamento por empresa no servidor.
- **Antes de produção comercial:** revisão especializada de segurança e
  conformidade jurídica, HSM/KMS para a chave emissora, raiz offline,
  backup criptografado testado, LGPD (termos/privacidade/DPO) e plano
  pago de banco/servidor. O estágio atual é homologação.
- CSR é o caminho recomendado: a chave do titular nunca sai do aparelho.
- Token Mercado Pago só dentro do sistema (Configurações), nunca no chat.

## Rodar / testar
```
pip install -r requirements.txt
uvicorn app.main:app --port 8000   # admin@ideia.local / admin123 (trocar!)
pytest tests -q
```
Variáveis: `DATABASE_URL` (PostgreSQL; sem ela SQLite local),
`DB_SCHEMA`, `SECRET_KEY`, `ADMIN_USER`, `ADMIN_PASSWORD`, `PUBLIC_URL`.

## Planos
Essencial R$ 49,90/mês (10 certificados) · Profissional R$ 99,90/mês
(50) · Empresarial R$ 199,90/mês (250). Teste grátis de 7 dias.

## Aplicativo e biometria
Botão **📲 Adicionar à área de trabalho** no login (PWA: manifest, ícones e
service worker; Android/Windows instala pelo botão, iPhone via Compartilhar →
Adicionar à Tela de Início). **🔐 Entrar com digital / rosto**: cadastre o
aparelho em Configurações → Digital / rosto neste aparelho (WebAuthn, só o
autenticador embutido neste aparelho, só a chave pública no servidor; a senha
continua valendo e trocar a senha invalida o aparelho). **Para assinar PDF a
biometria é obrigatória**: o desafio é amarrado ao SHA-256 do documento e ao
certificado, e a tela de assinatura oferece cadastrar o aparelho antes. O PDF
assinado termina com a página do selo (QR Code vetorial p/ impressão, dados,
SHA-256 quebrado em duas linhas, horário de Fortaleza); assinaturas antigas
baixam o comprovante com o mesmo selo e QR.

## Chat MINHA IDEIA! (v1.7.1)
Botão flutuante **💡 MINHA IDEIA!** para o cliente (digitar, falar no
microfone pt-BR ou anexar **foto/print pelo botão + 📎**, JPG/PNG/WebP
até 3 MB com prévia; servidor confere magic bytes e dimensões e guarda
no banco isolado por cliente/empresa — só dono e administrador veem,
outro cliente recebe 403): o Rafael (resposta automática local por
regras, sem fingir humano) **lê o print anexado** (OCR português no
aparelho, Tesseract.js): cita o que aparece na imagem, reconhece a
tela (assinatura eletrônica, certificados, emissões, verificação do
selo/QR, login), responde/orienta pelo conteúdo e erro legível entra
em reparo automático; sem texto legível, diz honestamente que não leu
e o Renilson vê a imagem. Texto lido guardado junto do anexo isolado
(segredos mascarados). Ele responde dúvidas de
sistema/configuração/uso na hora e
**faz pedido individual claro só na conta do cliente** (ex.: tema
verde/escuro/padrão), registrando como *feita* para o Renilson ser
avisado. **Erro/bug é reparo automático, sem autorização**: entra como
*reparo*, o Renilson é avisado do reparo e, ao concluir, marca feita e o
cliente é avisado. Autorização só para mudança de
formulário/programação/coisa diferente ou que afete outros, que fica
*pendente* na caixa **💡 Ideias dos clientes** (só administrador, com
contador, aprovar/recusar/marcar feita e responder na conversa). Fora
do sistema, encaminha ao administrador sem responder o assunto. Nunca
promete preço/prazo, nunca pede senha/token/chave (segredo colado é
mascarado) e nunca apresenta certificado privado como ICP-Brasil.
Vigia do chat principal: `GET /api-vigia/ideias` com header
`X-Vigia-Token` igual à env `VIGIA_IDEIAS_TOKEN` (sem a env, 404).

## Padronização linha PRO / modelo DJ (v1.6.1)
Login primeiro ao reabrir o sistema (token só na sessão da aba, igual DJ;
sessão antiga guardada é apagada; retorno do Mercado Pago também volta ao
login com o aviso). Olhinho em **toda** senha: login, cadastro (2x), novo
usuário, token/chave Mercado Pago (Dashboard e Configurações) e senha do
PFX — que saiu do `prompt` para tela própria com voltar. Seta voltar só nas
páginas secundárias e nos modais (PFX, MINHA IDEIA), nunca no Dashboard.
**NÃO SOU CLIENTE — teste grátis 7 dias** mantém a regra atual. Biometria de
entrada (WebAuthn do aparelho, Configurações) e biometria obrigatória para
assinar PDF seguem distintas, sem guardar foto/digital. Certificado privado,
nunca ICP-Brasil; Mercado Pago conectado sem tocar nas credenciais.
