# 3105 Central API

API inicial de gerenciamento de funções, KEYs e permissões para o 3105.

## Variáveis obrigatórias no Render
- `SUPABASE_URL`: Project URL do Supabase.
- `SUPABASE_SERVICE_ROLE_KEY`: chave secreta do servidor (nunca usar na IPA, navegador ou GitHub).
- `ADMIN_API_TOKEN`: token longo e aleatório para proteger rotas `/admin/*`.

O `render.yaml` cria `ADMIN_API_TOKEN` automaticamente. Configure as outras duas variáveis no painel do Render.

## Implantação
Crie um repositório GitHub novo e envie estes arquivos para a raiz. No Render, crie um Web Service ligado ao repositório. O `render.yaml` configura build, start e health check.

## Endpoints
- `GET /health`
- `GET /docs`
- `POST /admin/functions` (Bearer ADMIN_API_TOKEN)
- `GET /admin/functions` (Bearer ADMIN_API_TOKEN)
- `POST /admin/keys` (Bearer ADMIN_API_TOKEN)
- `GET /admin/keys` (Bearer ADMIN_API_TOKEN)
- `POST /admin/permissions` (Bearer ADMIN_API_TOKEN)
- `DELETE /admin/permissions` (Bearer ADMIN_API_TOKEN)
- `POST /client/activate`
- `POST /client/check`

A KEY é armazenada somente como SHA-256; a chave em texto puro é exibida apenas na criação. A primeira ativação vincula a KEY a um dispositivo.

## Importante
Este pacote implementa somente gerenciamento legítimo de licenças e permissões. Não inclui mecanismos de exploração, escape de sandbox ou evasão de detecção. A IPA existente ainda precisará de uma adaptação específica para consumir estes endpoints; esta API não recompila nem modifica automaticamente o binário iOS.
