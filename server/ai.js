// ============================================================
// SOC TRAINER SERVER — AI engine (Groq, server-side key)
// Mirrors the hardened client api.js: timeout, retry with
// backoff honoring Retry-After, shape validation. Adds JSON
// mode for structured case generation.
// ============================================================

const GROQ_URL = "https://api.groq.com/openai/v1/chat/completions";
const MODEL = process.env.GROQ_MODEL || "llama-3.3-70b-versatile";
const TIMEOUT_MS = 60_000;
const MAX_RETRIES = 2;

export const aiEnabled = () => !!process.env.GROQ_API_KEY;

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function once(body) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), TIMEOUT_MS);
  let response;
  try {
    response = await fetch(GROQ_URL, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: "Bearer " + process.env.GROQ_API_KEY,
      },
      body: JSON.stringify(body),
      signal: controller.signal,
    });
  } catch (err) {
    const e = new Error(err.name === "AbortError" ? "AI request timed out." : "Could not reach the AI provider.");
    e.retryable = true;
    throw e;
  } finally { clearTimeout(timer); }

  const text = await response.text();
  let data = null;
  try { data = text ? JSON.parse(text) : null; } catch { /* handled below */ }

  if (!response.ok) {
    const e = new Error(`AI provider error [${response.status}] ${data?.error?.message || ""}`.trim());
    e.retryable = response.status === 429 || response.status >= 500;
    const ra = parseFloat(response.headers.get("retry-after"));
    if (!Number.isNaN(ra)) e.retryAfterMs = ra * 1000;
    throw e;
  }
  const content = data?.choices?.[0]?.message?.content;
  if (typeof content !== "string" || !content.trim()) {
    const e = new Error("AI returned an empty response.");
    e.retryable = true;
    throw e;
  }
  return content;
}

/**
 * groqChat({ system, user, json = false, temperature, maxTokens })
 * → Promise<string>  (rejects with Error carrying .retryable)
 */
export async function groqChat({ system, user, json = false, temperature = 0.75, maxTokens = 2000 }) {
  if (!aiEnabled()) { const e = new Error("NO_AI"); e.code = "NO_AI"; throw e; }
  const body = {
    model: MODEL,
    temperature,
    max_tokens: maxTokens,
    messages: [
      { role: "system", content: system },
      { role: "user", content: user },
    ],
  };
  if (json) body.response_format = { type: "json_object" };

  let lastErr;
  for (let attempt = 0; attempt <= MAX_RETRIES; attempt++) {
    try { return await once(body); }
    catch (err) {
      lastErr = err;
      if (!err.retryable || attempt === MAX_RETRIES) throw err;
      await sleep(err.retryAfterMs ?? 1500 * 2 ** attempt + Math.random() * 400);
    }
  }
  throw lastErr;
}
