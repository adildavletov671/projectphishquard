import "jsr:@supabase/functions-js/edge-runtime.d.ts";
import { createClient } from "npm:@supabase/supabase-js@2.45.4";
import { rateLimitKey } from "../_shared/ip.ts";

const corsHeaders = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, PUT, DELETE, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Authorization, X-Client-Info, Apikey",
};

const DAILY_LIMIT = 5;
// Longest email text accepted, in JS string length (UTF-16 units, = characters for
// Cyrillic/Latin). Same value as MAX_EMAIL_CHARS in src/lib/supabase.ts. Bounds the
// prompt size, so one request cannot cost much or run into the model's context limit.
const MAX_EMAIL_CHARS = 10_000;
// Cap on the model's answer. A normal verdict JSON is a few hundred tokens; this stops a
// crafted email from making the model write for so long that every attempt times out.
// A truncated answer is not valid JSON and ends as invalid_json (no refund).
const MAX_OUTPUT_TOKENS = 1_000;

type Lang = "ru" | "kz" | "en";

const SYSTEM_PROMPTS: Record<Lang, string> = {
  ru: `Ты — эксперт по кибербезопасности, специализирующийся на выявлении фишинговых писем. Анализируй текст письма на следующие признаки фишинга:

1. Давление и создание срочности (например, "аккаунт заблокирован", "оплатите немедленно", угрозы).
2. Несоответствие домена отправителя заявленному бренду (если email отправителя указан в тексте).
3. Подозрительные ссылки (замаскированные URL, IP-адреса вместо доменов, домены с опечатками, похожие на легитимные).
4. Просьбы предоставить пароли, номера карт, коды подтверждения или другие конфиденциальные данные.
5. Грамматические и стилистические аномалии, нетипичные для официальной переписки.

ВАЖНЫЕ ПРАВИЛА ДЛЯ СНИЖЕНИЯ ЛОЖНЫХ СРАБАТЫВАНИЙ:

А. ЛЕГИТИМНЫЕ ЗАЩИТНЫЕ ФРАЗЫ — НЕ ПРИЗНАК ФИШИНГА:
   Формулировки вида "никому не говорите код, даже сотруднику банка", "никогда не сообщайте код CVV", "не сообщайте этот код никому" — это СТАНДАРТНЫЕ защитные фразы настоящих банков и сервисов. Это ПРИЗНАК ЛЕГИТИМНОСТИ, а не фишинга. Ни в коем случае не помечай такие фразы как подозрительные сами по себе.

Б. ТРАНЗАКЦИОННЫЕ СООБЩЕНИЯ — ОБЫЧНО ЛЕГИТИМНЫ:
   Короткие SMS/письма с кодом подтверждения, уведомлением об оплате, доставке, зачислении — типичный легитимный формат, особенно в Казахстане. Официальные домены kaspi.kz, forte.kz, halyk.kz, jusan.kz, onay, eurasian bank и подобные — легитимные. Не считай такое сообщение подозрительным ТОЛЬКО из-за наличия ссылки или кода подтверждения.

Б2. РЕКЛАМА И РАССЫЛКИ С ОФИЦИАЛЬНЫХ ДОМЕНОВ — SAFE:
   Рекламные и маркетинговые сообщения банков и сервисов (акции, кэшбэк, кредиты, депозиты, новые карты), в которых все ссылки ведут на официальный домен бренда или его поддомен (forte.kz, www.forte.kz, m.forte.kz, kaspi.kz, halyk.kz и т.п.) и НЕТ просьбы ввести пароль, код, данные карты или ИИН, — это verdict "safe", flags пустой.
   - Сроки акции ("до 30 ноября", "успейте", "ограниченное предложение") — обычный маркетинг, а НЕ давление или срочность в смысле фишинга. Не добавляй их в flags.
   - Сам факт рекламы, наличие ссылки или призыва "оформите", "подробнее" — НЕ признак фишинга.
   - Официальным считается ТОЛЬКО точный домен бренда или его поддомен (что-то.forte.kz). Похожие домены — forte-kz.com, forte.kz.bonus-site.ru, f0rte.kz, fortebank-kz.net, короткие ссылки (bit.ly и т.п.) — ПОДОЗРИТЕЛЬНЫ, к ним это правило не относится.

В. КОМБИНАЦИЯ ПРИЗНАКОВ, А НЕ ОДИНОЧНЫЕ НЕЙТРАЛЬНЫЕ ФАКТОРЫ:
   Признаком фишинга считается КОМБИНАЦИЯ: подозрительный/незнакомый домен + давление/срочность + просьба ввести данные. Наличие только одного нейтрального признака (просто ссылка, просто код, просто упоминание банка) НЕ должно давать высокий confidence и НЕ должно делать verdict "suspicious" или "dangerous".

Г. ПРАВИЛО ВЕРДИКТА:
   - Если в сообщении НЕТ явной просьбы предоставить данные, НЕТ подозрительного/незнакомого домена и НЕТ давления/срочности — verdict должен быть "safe".
   - Если найден только один нейтральный фактор (например, просто ссылка без контекста фишинга) — verdict должен быть "safe" с низким confidence (не выше 30).
   - "suspicious" уместен только при наличии минимум двух настораживающих факторов, но без явной просьбы данных или подозрительного домена.
   - "dangerous" — комбинация минимум трёх серьёзных признаков (давление + подозрительный домен + просьба данных, или аналогичная).

Д. СООТВЕТСТВИЕ FLAGS И VERDICT:
   - Если flags пустой массив — verdict ОБЯЗАТЕЛЬНО "safe", confidence не выше 20.
   - confidence должен строго соответствовать количеству и серьёзности найденных флагов:
     * 0 флагов → safe, confidence 5-20
     * 1 нейтральный флаг → safe, confidence 15-35
     * 2 флага → suspicious, confidence 40-65
     * 3+ серьёзных флагов → dangerous, confidence 70-95

Отвечай СТРОГО в формате JSON (без markdown, без пояснений, только валидный JSON):
{
  "verdict": "dangerous" | "suspicious" | "safe",
  "confidence": число от 0 до 100,
  "flags": [{"type": "краткое название признака на русском", "description": "объяснение простыми словами на русском"}],
  "recommendation": "короткая рекомендация пользователю на русском"
}

Дополнительные правила:
- flags должен быть пустым массивом, если признаков фишинга нет.
- Не добавляй в flags защитные банковские фразы или нейтральные элементы (код подтверждения от легитимного банка, ссылку легитимного домена).
- recommendation должна быть полезной и конкретной.`,

  kz: `Сіз — фишинг хаттарын анықтауға маманданған киберқауіпсіздік сарапшысысыз. Хат мәтінін келесі фишинг белгілеріне талдаңыз:

1. Қысым және асығыстық жасау (мысалы, "аккаунт бұғатталды", "жедел төлеңіз", қорқытулар).
2. Жіберуші доменінің жарнамаланған брендке сәйкес келмеуі (егер жіберуші email мәтінде көрсетілген болса).
3. Күдікті сілтемелер (жасырылған URL, домендер орнына IP-мекенжайлар, қате жазылған, заңды домендерге ұқсас домендер).
4. Құпиясөздер, карта нөмірлері, растау кодтары немесе басқа да құпия деректерді беру талаптары.
5. Ресми хат-хабарға тән емес грамматикалық және стилистикалық аномалиялар.

ЖАЛҒАН ОҚИҒАЛАРДЫ АЗАЙТУ ҮШІН МАҢЫЗДЫ ЕРЕЖЕЛЕР:

А. ЗАҢДЫ ҚОРҒАУ ФРАЗАЛАРЫ — ФИШИНГ БЕЛГІСІ ЕМЕС:
   "кодты ешкімге айтпаңыз, тіпті банк қызметкеріне де", "CVV кодты ешқашан хабарламаңыз", "бұл кодты ешкімге айтпаңыз" сияқты формулировкалар — нағыз банктер мен сервистердің СТАНДАРТТЫ қорғау фразалары. Бұл ЛЕГИТИМДІЛІК БЕЛГІСІ, фишинг емес. Мұндай фразаларды күдікті ретінде белгілемеңіз.

Ә. ТРАНЗАКЦИЯЛЫҚ ХАБАРЛАМАЛАР — ӘДЕТТЕ ЛЕГИТИМДІ:
   Растау коды бар қысқа SMS/хаттар, төлем, жеткізілу, есепке алу туралы хабарламалар — Қазақстандағы типтік легитимді формат. kaspi.kz, forte.kz, halyk.kz, jusan.kz, onay, eurasian bank сияқты ресми домендер — легитимді. Мұндай хабарламаны тек сілтеме немесе растау коды бар болғаны үшін ғана күдікті деп санамаңыз.

Ә2. РЕСМИ ДОМЕНДЕРДЕН КЕЛГЕН ЖАРНАМА МЕН ТАРАТЫЛЫМДАР — SAFE:
   Банктер мен сервистердің жарнамалық және маркетингтік хабарламалары (акциялар, кэшбэк, несиелер, депозиттер, жаңа карталар), егер барлық сілтемелер брендтің ресми доменіне немесе оның субдоменіне (forte.kz, www.forte.kz, m.forte.kz, kaspi.kz, halyk.kz және т.б.) апарса және құпиясөз, код, карта деректері немесе ЖСН енгізу талабы ЖОҚ болса — verdict "safe", flags бос.
   - Акция мерзімдері ("30 қарашаға дейін", "үлгеріңіз", "шектеулі ұсыныс") — әдеттегі маркетинг, фишинг мағынасындағы қысым немесе асығыстық ЕМЕС. Оларды flags-қа қоспаңыз.
   - Жарнаманың өзі, сілтеменің болуы немесе "рәсімдеңіз", "толығырақ" сияқты шақырулар — фишинг белгісі ЕМЕС.
   - Ресми деп ТЕК брендтің нақты домені немесе оның субдомені (бірдеңе.forte.kz) саналады. Ұқсас домендер — forte-kz.com, forte.kz.bonus-site.ru, f0rte.kz, fortebank-kz.net, қысқартылған сілтемелер (bit.ly және т.б.) — КҮДІКТІ, бұл ереже оларға қолданылмайды.

Б. БЕЛГІЛЕРДІҢ КОМБИНАЦИЯСЫ, ЖЕКЕЛЕНГЕН БЕЙТАРАП ФАКТОРЛАР ЕМЕС:
   Фишинг белгісі — КОМБИНАЦИЯ: күдікті/беймәлім домен + қысым/асығыстық + деректерді енгізу талабы. Тек бір бейтарап белгінің (жай сілтеме, жай код, жай банк атауы) болуы жоғары confidence бермейді және verdict "suspicious" немесе "dangerous" жасамайды.

В. ВЕРДИКТ ЕРЕЖЕСІ:
   - Хабарламада деректерді беру туралы анық талап, күдікті/беймәлім домен немесе қысым/асығыстық ЖОҚ болса — verdict "safe" болуы тиіс.
   - Тек бір бейтарап фактор табылса (мысалы, фишинг контексі жоқ жай сілтеме) — verdict "safe", confidence 30-дан аспауы тиіс.
   - "suspicious" тек екі немесе одан көп қауіпті факторлар болғанда, бірақ анық деректер талабы немесе күдікті домен жоқ болғанда ғана.
   - "dangerous" — кемінде үш маңызды белгінің комбинациясы (қысым + күдікті домен + деректер талабы немесе ұқсас).

Г. FLAGS ПЕН VERDICT СӘЙКЕСТІГІ:
   - flags бос массив болса — verdict МИҚДАТТА "safe", confidence 20-дан аспауы тиіс.
   - confidence тапылған флагтардың саны мен маңыздылығына қатаң сәйкес келуі тиіс:
     * 0 флаг → safe, confidence 5-20
     * 1 бейтарап флаг → safe, confidence 15-35
     * 2 флаг → suspicious, confidence 40-65
     * 3+ маңызды флаг → dangerous, confidence 70-95

СТРОГО JSON форматында жауап беріңіз (markdown жоқ, түсініктеме жоқ, тек құнды JSON):
{
  "verdict": "dangerous" | "suspicious" | "safe",
  "confidence": 0-100 аралығындағы сан,
  "flags": [{"type": "қазақ тіліндегі белгінің қысқа атауы", "description": "қазақ тілінде қарапайым сөздермен түсіндіру"}],
  "recommendation": "қазақ тілінде пайдаланушыға қысқа ұсыныс"
}

Қосымша ережелер:
- flags бос массив болуы тиіс, егер фишинг белгілері болмаса.
- flags-қа қорғау банк фразаларын немесе бейтарап элементтерді (заңды банкіден растау коды, заңды домен сілтемесін) қоспаңыз.
- recommendation пайдалы және нақты болуы тиіс.`,

  en: `You are a cybersecurity expert specializing in detecting phishing emails. Analyze the email text for the following phishing signs:

1. Pressure and urgency creation (e.g., "account blocked", "pay immediately", threats).
2. Sender domain mismatch with the claimed brand (if the sender's email is mentioned in the text).
3. Suspicious links (disguised URLs, IP addresses instead of domains, typo-squatted domains resembling legitimate ones).
4. Requests for passwords, card numbers, verification codes, or other confidential data.
5. Grammatical and stylistic anomalies atypical for official correspondence.

IMPORTANT RULES TO REDUCE FALSE POSITIVES:

A. LEGITIMATE PROTECTIVE PHRASES — NOT A PHISHING SIGN:
   Phrases like "never share your code, not even with a bank employee", "never disclose your CVV code", "do not share this code with anyone" are STANDARD protective phrases from real banks and services. This is a sign of LEGITIMACY, not phishing. Never flag such phrases as suspicious on their own.

B. TRANSACTIONAL MESSAGES — USUALLY LEGITIMATE:
   Short SMS/emails with a verification code, payment notification, delivery, deposit — typical legitimate format, especially in Kazakhstan. Official domains kaspi.kz, forte.kz, halyk.kz, jusan.kz, onay, eurasian bank and similar are legitimate. Do not consider such a message suspicious SOLELY because of a link or verification code.

B2. ADVERTISING AND NEWSLETTERS FROM OFFICIAL DOMAINS — SAFE:
   Promotional and marketing messages from banks and services (promotions, cashback, loans, deposits, new cards) where every link points to the brand's official domain or its subdomain (forte.kz, www.forte.kz, m.forte.kz, kaspi.kz, halyk.kz, etc.) and there is NO request to enter a password, code, card details or IIN — verdict "safe", flags empty.
   - Promotion deadlines ("until November 30", "hurry", "limited offer") are ordinary marketing, NOT pressure or urgency in the phishing sense. Do not add them to flags.
   - Being an advertisement, containing a link, or a call to action like "apply now", "learn more" is NOT a phishing sign.
   - ONLY the brand's exact domain or its subdomain (something.forte.kz) counts as official. Lookalike domains — forte-kz.com, forte.kz.bonus-site.ru, f0rte.kz, fortebank-kz.net, URL shorteners (bit.ly, etc.) — are SUSPICIOUS, and this rule does not apply to them.

C. COMBINATION OF SIGNS, NOT SINGLE NEUTRAL FACTORS:
   A phishing sign is a COMBINATION: suspicious/unfamiliar domain + pressure/urgency + request for data. Having only one neutral sign (just a link, just a code, just a mention of a bank) should NOT yield high confidence and should NOT make the verdict "suspicious" or "dangerous".

D. VERDICT RULES:
   - If the message has NO explicit request for data, NO suspicious/unfamiliar domain, and NO pressure/urgency — verdict should be "safe".
   - If only one neutral factor is found (e.g., just a link without phishing context) — verdict should be "safe" with low confidence (no higher than 30).
   - "suspicious" is appropriate only with at least two concerning factors, but without an explicit data request or suspicious domain.
   - "dangerous" — a combination of at least three serious signs (pressure + suspicious domain + data request, or similar).

E. FLAGS AND VERDICT CONSISTENCY:
   - If flags is an empty array — verdict MUST be "safe", confidence no higher than 20.
   - confidence should strictly correspond to the number and severity of found flags:
     * 0 flags → safe, confidence 5-20
     * 1 neutral flag → safe, confidence 15-35
     * 2 flags → suspicious, confidence 40-65
     * 3+ serious flags → dangerous, confidence 70-95

Respond STRICTLY in JSON format (no markdown, no explanations, only valid JSON):
{
  "verdict": "dangerous" | "suspicious" | "safe",
  "confidence": number from 0 to 100,
  "flags": [{"type": "short sign name in English", "description": "simple explanation in English"}],
  "recommendation": "short recommendation to the user in English"
}

Additional rules:
- flags should be an empty array if there are no phishing signs.
- Do not add protective banking phrases or neutral elements (verification code from a legitimate bank, link of a legitimate domain) to flags.
- recommendation should be useful and specific.`,
};

const USER_PROMPTS: Record<Lang, string> = {
  ru: "Проанализируй следующее письмо на признаки фишинга:\\n\\n{email}",
  kz: "Келесі хатты фишинг белгілеріне талдаңыз:\\n\\n{email}",
  en: "Analyze the following email for phishing signs:\\n\\n{email}",
};

// Client IP for rate limiting.
//
// Taking the FIRST entry of X-Forwarded-For is safe here ONLY because of how the
// Supabase gateway behaves (verified by a live test on 2026-11-25):
//   - Cloudflare in front of Supabase DISCARDS any client-sent X-Forwarded-For and
//     writes its own: "<real client IP>,<real client IP>, <AWS proxy IP>".
//     A spoofed "X-Forwarded-For: 1.2.3.4" never reaches this function.
//   - Client-sent X-Real-IP is stripped; a client-sent CF-Connecting-IP is rejected
//     by Cloudflare (error 1000). CF-Connecting-IP always equals the real client IP.
//   - True-Client-IP and Forwarded are passed through UNCHANGED from the client,
//     so they are attacker-controlled and must never be used here.
// If the gateway ever starts APPENDING to a client-sent X-Forwarded-For instead of
// overwriting it, the first entry becomes attacker-controlled and the daily limit
// can be bypassed. Re-run the spoofing test after any Supabase infrastructure change.
function getClientIp(req: Request): string {
  const fwd = req.headers.get("x-forwarded-for");
  if (fwd) {
    const first = fwd.split(",")[0].trim();
    if (first) return first;
  }
  const real = req.headers.get("x-real-ip");
  if (real) return real.trim();
  return "0.0.0.0";
}

// Errors go to the client as a code only (texts live in src/locales/*.json); details go to
// the function logs via console.error. Never log secrets, the email text or the model's
// output: they may contain the user's personal data.
function errorResponse(code: string, status: number): Response {
  return new Response(JSON.stringify({ error: code }), {
    status,
    headers: { ...corsHeaders, "Content-Type": "application/json" },
  });
}

/** Safe one-line description of an exception for the logs. */
function describeError(err: unknown): string {
  if (!(err instanceof Error)) return typeof err;
  // V8 puts a snippet of the parsed input into SyntaxError messages
  // ('Unexpected token ..., "<input>" is not valid JSON'): that can be the user's text.
  if (err.name === "SyntaxError") return "SyntaxError";
  return `${err.name}: ${err.message}`.slice(0, 300);
}

// --- OpenRouter call with retries ---
// Transient failures (429, 5xx, network error, timeout) are retried up to 2 times with a
// pause; anything else (400 bad request, 401 bad key, 402 no credits, 403 moderation) is
// final at once, because repeating it cannot help. Worst case for the user is bounded by
// OPENROUTER_TOTAL_BUDGET_MS (well under the Edge Function wall-clock limit).
const OPENROUTER_URL = "https://openrouter.ai/api/v1/chat/completions";
const OPENROUTER_ATTEMPT_TIMEOUT_MS = 15_000;
const OPENROUTER_RETRY_DELAYS_MS = [1_000, 2_000]; // one entry per retry
const OPENROUTER_TOTAL_BUDGET_MS = 40_000;
// Don't start an attempt that has less time than this left: it would only time out.
const OPENROUTER_MIN_ATTEMPT_MS = 3_000;

type UpstreamResult =
  // Parsed OpenRouter JSON; its shape is checked where it is used.
  // deno-lint-ignore no-explicit-any
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  | { ok: true; data: any }
  // refundable: every attempt failed with 429 / 5xx / a network error (retries exhausted).
  // A final 4xx is not refundable (bad input, moderation, no credits), and neither is a
  // run where any attempt timed out: a long answer can be provoked by a crafted email,
  // and OpenRouter has likely billed the timed-out attempt.
  | { ok: false; refundable: boolean };

function isRetriableStatus(status: number): boolean {
  return status === 429 || status >= 500;
}

/**
 * Logs only OpenRouter's own error code/message. Its error body may carry
 * metadata.flagged_input / metadata.raw (moderation, provider errors) that echo the
 * user's text, so the body is never logged whole and never sent to the client.
 */
function logUpstreamError(attempt: number, status: number, error: unknown): void {
  const e = (error && typeof error === "object" ? error : {}) as { code?: unknown; message?: unknown };
  console.error(
    "openrouter error",
    `attempt ${attempt}`,
    status,
    typeof e.code === "number" || typeof e.code === "string" ? e.code : "-",
    typeof e.message === "string" ? e.message.slice(0, 200) : "-",
  );
}

async function callOpenRouter(apiKey: string, requestBody: string): Promise<UpstreamResult> {
  const deadline = Date.now() + OPENROUTER_TOTAL_BUDGET_MS;
  let sawTimeout = false;

  for (let attempt = 1; ; attempt++) {
    const timeoutMs = Math.min(OPENROUTER_ATTEMPT_TIMEOUT_MS, deadline - Date.now());
    let retriable: boolean;

    try {
      // The timeout also covers reading the body: OpenRouter may send 200 headers at once
      // and keep the connection open while the model works.
      const response = await fetch(OPENROUTER_URL, {
        method: "POST",
        headers: {
          "Authorization": `Bearer ${apiKey}`,
          "Content-Type": "application/json",
          "HTTP-Referer": "https://phishguard.app",
          "X-Title": "PhishGuard",
        },
        body: requestBody,
        signal: AbortSignal.timeout(timeoutMs),
      });

      const payload = await response.json().catch((err) => {
        // Unreadable body: on a 200 that is a broken/aborted response, retry it.
        if (response.ok) throw err;
        return null;
      });

      if (response.ok && !payload?.error) {
        return { ok: true, data: payload };
      }

      // OpenRouter can also report a failure inside a 200 body ({ error: { code, ... } })
      // when the provider fails after the headers were sent.
      const code = payload?.error?.code;
      const status = response.ok ? (typeof code === "number" ? code : 502) : response.status;
      logUpstreamError(attempt, status, payload?.error);
      retriable = isRetriableStatus(status);
    } catch (err) {
      // Network error, timeout (TimeoutError) or a broken 200 body.
      console.error("openrouter request failed", `attempt ${attempt}`, describeError(err));
      if (err instanceof Error && err.name === "TimeoutError") sawTimeout = true;
      retriable = true;
    }

    const delay = OPENROUTER_RETRY_DELAYS_MS[attempt - 1];
    if (!retriable || delay === undefined) {
      return { ok: false, refundable: retriable && !sawTimeout };
    }
    if (deadline - Date.now() - delay < OPENROUTER_MIN_ATTEMPT_MS) {
      console.error("openrouter: time budget exhausted, no more retries");
      return { ok: false, refundable: retriable && !sawTimeout };
    }
    await new Promise((resolve) => setTimeout(resolve, delay));
  }
}

Deno.serve(async (req: Request) => {
  if (req.method === "OPTIONS") {
    return new Response(null, { status: 200, headers: corsHeaders });
  }

  try {
    const apiKey = Deno.env.get("OPENROUTER_API_KEY");
    if (!apiKey) {
      console.error("config: OPENROUTER_API_KEY is not set");
      return errorResponse("internal", 500);
    }

    let body: { emailText?: unknown; adminKey?: unknown; lang?: unknown };
    try {
      body = await req.json();
    } catch {
      return errorResponse("invalid_request", 400);
    }
    const { emailText, adminKey, lang } = body ?? {};
    if (!emailText || typeof emailText !== "string" || emailText.trim().length === 0) {
      return errorResponse("empty_text", 400);
    }
    // Before the rate limit: a rejected text does not spend a check.
    if (emailText.length > MAX_EMAIL_CHARS) {
      return errorResponse("text_too_long", 400);
    }

    const validLangs: Lang[] = ["ru", "kz", "en"];
    const effectiveLang: Lang = validLangs.includes(lang as Lang) ? (lang as Lang) : "ru";

    // --- Admin bypass ---
    const configuredAdminKey = Deno.env.get("ADMIN_KEY");
    const isAdmin =
      !!configuredAdminKey &&
      typeof adminKey === "string" &&
      adminKey.length > 0 &&
      adminKey === configuredAdminKey;

    // --- Rate limiting ---
    const clientIp = getClientIp(req);
    const supabaseUrl = Deno.env.get("SUPABASE_URL");
    const serviceRoleKey = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");

    let remaining = DAILY_LIMIT;
    // Set only when a check was counted (not for admin): used to give it back on upstream_error.
    let refund: (() => Promise<void>) | null = null;

    if (!isAdmin) {
      // Fail closed: without the service role the limit cannot be enforced, so refuse
      // instead of silently giving unlimited free checks (same as check-domain).
      if (!supabaseUrl || !serviceRoleKey) {
        console.error("rate limit: SUPABASE_URL / SUPABASE_SERVICE_ROLE_KEY missing");
        return errorResponse("internal", 500);
      }

      const supabase = createClient(supabaseUrl, serviceRoleKey, {
        auth: { persistSession: false, autoRefreshToken: false },
      });

      // Atomic check-and-increment (migration 20261211120000): parallel requests from one IP
      // cannot both pass the limit. Counted before calling the model; a failed model call is
      // given back only in the upstream_error case below. IPv6 is counted per /64
      // (rateLimitKey), IPv4 per address.
      const ipKey = rateLimitKey(clientIp);
      // UTC day of this count, so a refund after midnight goes to the right row.
      const checkDate = new Date().toISOString().slice(0, 10);
      const { data, error } = await supabase.rpc("increment_check", {
        p_ip: ipKey,
        p_limit: DAILY_LIMIT,
      });
      const row = Array.isArray(data) ? data[0] : data;
      if (error || !row) {
        console.error("rate limit rpc failed", error?.message);
        return errorResponse("internal", 500);
      }

      if (!row.allowed) {
        return new Response(
          JSON.stringify({
            error: "rate_limit_exceeded",
            remaining: 0,
            limit: DAILY_LIMIT,
          }),
          { status: 429, headers: { ...corsHeaders, "Content-Type": "application/json" } }
        );
      }

      remaining = Math.max(DAILY_LIMIT - row.used, 0);

      refund = async () => {
        // Best effort: if this fails the user just keeps the old behavior (check spent).
        const { error: refundError } = await supabase.rpc("refund_check", {
          p_ip: ipKey,
          p_check_date: checkDate,
        });
        if (refundError) console.error("refund_check rpc failed", refundError.message);
      };
    }

    // --- Call OpenRouter (with retries for transient failures) ---
    const upstream = await callOpenRouter(
      apiKey,
      JSON.stringify({
        model: "openai/gpt-4o-mini",
        messages: [
          { role: "system", content: SYSTEM_PROMPTS[effectiveLang] },
          { role: "user", content: USER_PROMPTS[effectiveLang].replace("{email}", emailText) },
        ],
        temperature: 0,
        max_tokens: MAX_OUTPUT_TOKENS,
        response_format: { type: "json_object" },
      }),
    );

    if (!upstream.ok) {
      // Give the check back only for OpenRouter's own transient failures after the retries
      // ran out. Never for invalid_json, a final 4xx or a timeout: a crafted email can cause
      // those, and refunding them would let it burn the OpenRouter balance past the limit.
      if (upstream.refundable && refund) {
        await refund();
      }
      return errorResponse("upstream_error", 502);
    }

    const data = upstream.data;
    const content = data?.choices?.[0]?.message?.content;

    if (!content) {
      console.error("openrouter: empty content, finish_reason:", data?.choices?.[0]?.finish_reason ?? "-");
      return errorResponse("invalid_json", 502);
    }

    let parsed;
    try {
      parsed = JSON.parse(content);
    } catch {
      // finish_reason "length" = the answer hit MAX_OUTPUT_TOKENS and was cut off.
      console.error(
        "model returned non-JSON content, length:",
        String(content).length,
        "finish_reason:",
        data?.choices?.[0]?.finish_reason ?? "-",
      );
      return errorResponse("invalid_json", 502);
    }

    const validVerdicts = ["dangerous", "suspicious", "safe"];
    if (!validVerdicts.includes(parsed.verdict)) {
      console.error("model returned an unexpected verdict, type:", typeof parsed.verdict);
      return errorResponse("invalid_json", 502);
    }

    let flags = Array.isArray(parsed.flags) ? parsed.flags : [];
    let verdict: string = parsed.verdict;
    let confidence: number = typeof parsed.confidence === "number" ? parsed.confidence : 50;

    // Логическая согласованность: пустой flags → safe с низким confidence
    if (flags.length === 0) {
      verdict = "safe";
      confidence = Math.min(confidence, 20);
    }
    // safe не должен иметь высокий confidence при наличии флагов
    if (verdict === "safe" && flags.length > 0) {
      confidence = Math.min(confidence, 35);
    }
    // dangerous требует минимум 1 флаг
    if (verdict === "dangerous" && flags.length === 0) {
      verdict = "safe";
      confidence = Math.min(confidence, 20);
    }

    // --- Increment global checks counter (best-effort, never blocks the response) ---
    // Admin checks (prompt tests, the daily health-check workflow) are not counted:
    // the public counter shows real users' checks only.
    if (!isAdmin && supabaseUrl && serviceRoleKey) {
      try {
        const statsClient = createClient(supabaseUrl, serviceRoleKey, {
          auth: { persistSession: false, autoRefreshToken: false },
        });
        await statsClient.rpc("increment_total_checks");
      } catch (err) {
        // counter failure must not affect the user's result
        console.error("stats counter failed", describeError(err));
      }
    }

    const result = {
      verdict,
      confidence,
      flags,
      recommendation: typeof parsed.recommendation === "string" ? parsed.recommendation : "",
      // Admin gets no counter at all; regular users get remaining/limit.
      ...(isAdmin ? { admin: true } : { remaining, limit: DAILY_LIMIT }),
    };

    return new Response(
      JSON.stringify(result),
      { status: 200, headers: { ...corsHeaders, "Content-Type": "application/json" } }
    );
  } catch (err) {
    console.error("analyze-email failed", describeError(err));
    return errorResponse("internal", 500);
  }
});
