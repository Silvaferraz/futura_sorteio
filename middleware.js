// Protege /resultado com senha. A senha fica na variável de ambiente RESULTADO_SENHA (painel da Vercel).
// Depois do login, um cookie mantém a pessoa logada por DIAS dias. Trocar a senha desloga todo mundo.

export const config = { matcher: ['/resultado', '/resultado/:path*'] };

const COOKIE = 'resultado_auth';
const DIAS = 30;
const MAX_TENTATIVAS = 5;   // tentativas erradas por IP...
const JANELA_SEG = 5 * 60;  // ...dentro de 5 minutos

// Contador de tentativas erradas por IP.
// Com Upstash Redis configurado (KV_REST_API_URL/TOKEN ou UPSTASH_REDIS_REST_URL/TOKEN) o limite vale de verdade.
// Sem ele, cai num contador em memória que só vale dentro de cada instância da Vercel (proteção parcial).
const redisUrl = () => process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
const redisTok = () => process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;
const memoria = new Map();

async function redis(cmds) {
  const r = await fetch(redisUrl() + '/pipeline', {
    method: 'POST',
    headers: { authorization: 'Bearer ' + redisTok(), 'content-type': 'application/json' },
    body: JSON.stringify(cmds),
  });
  if (!r.ok) throw new Error('redis ' + r.status);
  return (await r.json()).map(x => x.result);
}

// Devolve quantos segundos faltam de bloqueio (0 = liberado).
async function bloqueio(ip) {
  const k = 'resultado:falhas:' + ip;
  if (redisUrl() && redisTok()) {
    try {
      const [n, ttl] = await redis([['GET', k], ['TTL', k]]);
      return Number(n) >= MAX_TENTATIVAS ? Math.max(Number(ttl), 1) : 0;
    } catch { return 0; } // se o Redis cair, não trava o acesso (a senha continua exigida)
  }
  const m = memoria.get(k);
  if (!m || m.ate <= Date.now()) return 0;
  return m.n >= MAX_TENTATIVAS ? Math.ceil((m.ate - Date.now()) / 1000) : 0;
}

async function registrarFalha(ip) {
  const k = 'resultado:falhas:' + ip;
  if (redisUrl() && redisTok()) {
    try { const [n] = await redis([['INCR', k], ['EXPIRE', k, String(JANELA_SEG), 'NX']]); return Number(n); } catch { return 0; }
  }
  const m = memoria.get(k);
  if (!m || m.ate <= Date.now()) { memoria.set(k, { n: 1, ate: Date.now() + JANELA_SEG * 1000 }); return 1; }
  return ++m.n;
}

async function limparFalhas(ip) {
  const k = 'resultado:falhas:' + ip;
  if (redisUrl() && redisTok()) { try { await redis([['DEL', k]]); } catch {} return; }
  memoria.delete(k);
}

const ipDe = req =>
  (req.headers.get('x-real-ip') || (req.headers.get('x-forwarded-for') || '').split(',')[0] || 'desconhecido').trim();

async function token(senha) {
  const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode('futura-resultado:' + senha));
  return [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
}

function lerCookie(req, nome) {
  const m = (req.headers.get('cookie') || '').match(new RegExp('(?:^|;\\s*)' + nome + '=([^;]+)'));
  return m ? m[1] : null;
}

const mensagem = erro =>
  !erro ? '' :
  erro.bloqueado ? `<div class="err">Muitas tentativas erradas. Tente de novo em ${Math.ceil(erro.bloqueado / 60)} min.</div>` :
  `<div class="err">Senha incorreta.${erro.restam ? ` ${erro.restam} ${erro.restam === 1 ? 'tentativa restante' : 'tentativas restantes'}.` : ''}</div>`;

const pagina = erro => `<!doctype html><html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex">
<title>Futura People – Acesso restrito</title>
<link href="https://fonts.googleapis.com/css2?family=Manrope:wght@500;700;800&display=swap" rel="stylesheet">
<style>
*{box-sizing:border-box}body{margin:0;min-height:100vh;display:grid;place-items:center;font-family:Manrope,system-ui,sans-serif;background:linear-gradient(135deg,#eef4ff,#dbe8fb);color:#1c2b5a}
form{background:#fff;padding:36px 32px;border-radius:20px;width:min(360px,92vw);box-shadow:0 10px 40px rgba(28,43,90,.12)}
h1{font-size:22px;margin:0 0 6px}p{margin:0 0 22px;color:#5a6788;font-size:14px}
input{width:100%;padding:13px 14px;border:1.5px solid #d6deef;border-radius:12px;font:inherit;font-size:15px;outline:none}
input:focus{border-color:#0a8cf0}button{margin-top:14px;width:100%;padding:13px;border:0;border-radius:12px;background:#0a8cf0;color:#fff;font:inherit;font-weight:700;font-size:15px;cursor:pointer}
button:hover{background:#0877cc}.err{color:#c62828;font-size:13px;margin:10px 0 0}
</style></head><body>
<form method="POST" action="/resultado/">
<h1>Resultado do evento</h1><p>Digite a senha para ver os dados.</p>
<input type="password" name="senha" placeholder="Senha" autocomplete="current-password" autofocus required>
${mensagem(erro)}
<button type="submit">Entrar</button>
</form></body></html>`;

const html = (corpo, status) =>
  new Response(corpo, { status, headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' } });

export default async function middleware(req) {
  const senha = process.env.RESULTADO_SENHA;
  if (!senha) return new Response('RESULTADO_SENHA não configurada na Vercel.', { status: 500 });

  const esperado = await token(senha);
  if (lerCookie(req, COOKIE) === esperado) return; // logado: segue para a página normal

  if (req.method === 'POST') {
    const ip = ipDe(req);
    const espera = await bloqueio(ip);
    if (espera) return html(pagina({ bloqueado: espera }), 429);

    const form = await req.formData().catch(() => null);
    const digitada = form ? String(form.get('senha') || '') : '';
    if (digitada && (await token(digitada)) === esperado) {
      await limparFalhas(ip);
      return new Response(null, {
        status: 303,
        headers: {
          location: '/resultado/',
          'set-cookie': `${COOKIE}=${esperado}; Max-Age=${DIAS * 86400}; Path=/resultado; HttpOnly; Secure; SameSite=Lax`,
        },
      });
    }
    const falhas = await registrarFalha(ip);
    if (falhas >= MAX_TENTATIVAS) return html(pagina({ bloqueado: JANELA_SEG }), 429);
    return html(pagina({ restam: falhas ? MAX_TENTATIVAS - falhas : 0 }), 401);
  }

  return html(pagina(false), 401);
}
