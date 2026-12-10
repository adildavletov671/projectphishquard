import { useRef, useState } from "react";
import {
  AlertTriangle,
  Check,
  ChevronDown,
  ClipboardCopy,
  Globe,
  Loader2,
  ShieldAlert,
  Search,
} from "lucide-react";
import {
  CHECK_NAMES,
  checkDomain,
  DomainCheckError,
  type CheckName,
  type CheckResult,
  type DomainCheckResult,
  type Grade,
  type Severity,
} from "@/lib/supabase";
import type { TFunction } from "@/lib/i18n";
import {
  buildDomainReport,
  cleanDomainInput,
  describeFinding,
  formatDate,
  isNotScored,
  mainIssues,
  mxHosts,
  sortFindings,
  statusKey,
} from "@/lib/domainReport";
import { RemainingCounter } from "@/components/RemainingCounter";

const DAILY_LIMIT = 10;

const GRADE_STYLE: Record<Grade, string> = {
  A: "border-emerald-500/50 bg-emerald-950/40 text-emerald-300",
  B: "border-lime-500/50 bg-lime-950/40 text-lime-300",
  C: "border-amber-500/50 bg-amber-950/40 text-amber-300",
  D: "border-orange-500/50 bg-orange-950/40 text-orange-300",
  F: "border-red-500/50 bg-red-950/40 text-red-300",
};

const STATUS_STYLE: Record<string, string> = {
  pass: "border-emerald-500/40 bg-emerald-500/10 text-emerald-300",
  warn: "border-amber-500/40 bg-amber-500/10 text-amber-300",
  fail: "border-red-500/40 bg-red-500/10 text-red-300",
  info: "border-sky-500/40 bg-sky-500/10 text-sky-300",
  notScored: "border-slate-600 bg-slate-800/60 text-slate-400",
};

const SEVERITY_DOT: Record<Severity, string> = {
  critical: "bg-red-500",
  high: "bg-red-400",
  medium: "bg-amber-400",
  low: "bg-yellow-300",
  info: "bg-sky-400",
};

export function DomainCheck({
  t,
  has,
  adminKey,
}: {
  t: TFunction;
  has: (key: string) => boolean;
  adminKey?: string;
}) {
  const [input, setInput] = useState("");
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState<DomainCheckResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [remaining, setRemaining] = useState<number | null>(null);
  const [limit, setLimit] = useState(DAILY_LIMIT);
  const [isAdmin, setIsAdmin] = useState(false);
  // The response holds only codes, so a language switch simply re-renders it;
  // the request id only guards against an older request finishing after a newer one.
  const requestIdRef = useRef(0);

  const rateLimited = error === "rate_limit_exceeded";

  function applyCounter(extra: { remaining?: number; limit?: number; admin?: boolean }) {
    setIsAdmin(extra.admin === true);
    if (typeof extra.remaining === "number") setRemaining(extra.remaining);
    if (typeof extra.limit === "number") setLimit(extra.limit);
  }

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (loading) return;
    const domain = cleanDomainInput(input);
    if (!domain) {
      setError("empty");
      setResult(null);
      return;
    }
    setInput(domain);
    const requestId = ++requestIdRef.current;
    setLoading(true);
    setError(null);
    setResult(null);
    try {
      const res = await checkDomain(domain, adminKey);
      if (requestId !== requestIdRef.current) return;
      setResult(res);
      applyCounter(res);
    } catch (err) {
      if (requestId !== requestIdRef.current) return;
      if (err instanceof DomainCheckError) {
        setError(err.code);
        applyCounter(err);
        if (err.code === "rate_limit_exceeded") setRemaining(0);
      } else {
        setError("request_failed");
      }
    } finally {
      if (requestId === requestIdRef.current) setLoading(false);
    }
  }

  return (
    <div>
      <form onSubmit={handleSubmit}>
        <label htmlFor="domain-input" className="mb-2 block px-1 text-sm text-slate-400">
          {t("dc.label")}
        </label>
        <div className="group relative">
          <div className="absolute -inset-px rounded-2xl bg-gradient-to-br from-cyan-500/20 via-transparent to-emerald-500/20 opacity-0 transition-opacity duration-300 group-focus-within:opacity-100" />
          <div className="relative flex items-center rounded-2xl border border-slate-700/80 bg-slate-900/60 shadow-2xl shadow-black/40 backdrop-blur-sm transition-colors focus-within:border-cyan-400/60">
            <Globe className="ml-4 h-5 w-5 shrink-0 text-slate-500" />
            <input
              id="domain-input"
              type="text"
              inputMode="url"
              autoComplete="off"
              autoCapitalize="off"
              spellCheck={false}
              value={input}
              onChange={(e) => setInput(e.target.value)}
              placeholder={t("dc.placeholder")}
              className="w-full bg-transparent p-4 text-sm text-slate-100 placeholder:text-slate-600 focus:outline-none sm:text-base"
            />
          </div>
        </div>
        <p className="mt-2 px-1 text-xs leading-relaxed text-slate-500">{t("dc.hint")}</p>

        <button
          type="submit"
          disabled={loading}
          className="mt-5 flex w-full items-center justify-center gap-2 rounded-xl bg-gradient-to-r from-cyan-500 to-emerald-500 px-6 py-3.5 text-sm font-semibold text-slate-950 shadow-lg shadow-cyan-500/20 transition-all duration-200 hover:shadow-cyan-500/40 hover:brightness-110 focus:outline-none focus:ring-2 focus:ring-cyan-400/50 disabled:cursor-not-allowed disabled:opacity-40 disabled:shadow-none sm:text-base"
        >
          {loading ? (
            <>
              <Loader2 className="h-4 w-4 animate-spin" />
              {t("dc.checking")}
            </>
          ) : (
            <>
              <Search className="h-4 w-4" />
              {t("dc.button")}
            </>
          )}
        </button>

        {!isAdmin && (rateLimited || remaining !== null) && (
          <RemainingCounter
            remaining={rateLimited ? 0 : remaining ?? 0}
            limit={limit}
            rateLimited={rateLimited}
            t={t}
          />
        )}
      </form>

      {error && (
        <div
          className={`mt-6 flex items-center gap-2.5 rounded-xl border px-4 py-3 text-sm ${
            rateLimited ? "border-amber-500/40 bg-amber-950/30 text-amber-300" : "border-red-500/40 bg-red-950/30 text-red-300"
          }`}
        >
          <AlertTriangle className="h-4 w-4 shrink-0" />
          {t(has(`dc.err.${error}`) ? `dc.err.${error}` : "dc.err.request_failed", { limit })}
        </div>
      )}

      {result && <DomainResult result={result} t={t} has={has} />}
    </div>
  );
}

function DomainResult({
  result,
  t,
  has,
}: {
  result: DomainCheckResult;
  t: TFunction;
  has: (key: string) => boolean;
}) {
  const main = mainIssues(result, t, has);
  return (
    <div className="mt-8 space-y-4">
      {/* Grade */}
      <div className="rounded-2xl border border-slate-800 bg-slate-900/50 p-6">
        <div className="flex items-center gap-4">
          <div
            className={`flex h-16 w-16 shrink-0 items-center justify-center rounded-xl border text-4xl font-bold ${
              result.grade ? GRADE_STYLE[result.grade] : STATUS_STYLE.notScored
            }`}
          >
            {result.grade ?? "—"}
          </div>
          <div className="min-w-0 flex-1">
            <p className="break-all text-xl font-bold text-slate-50 sm:text-2xl">{result.domain}</p>
            <p className="mt-0.5 text-xs text-slate-500">{formatDate(result.checkedAt)}</p>
          </div>
          <div className="text-right">
            <p className="text-xs uppercase tracking-wider text-slate-400">{t("dc.scoreLabel")}</p>
            <p className="text-2xl font-bold tabular-nums text-slate-50 sm:text-3xl">
              {result.score ?? "—"}
              <span className="text-base font-medium text-slate-500">/100</span>
            </p>
          </div>
        </div>
        {result.score === null && <p className="mt-3 text-sm text-slate-400">{t("dc.noScore")}</p>}
      </div>

      {/* Key issues: up to 3 critical/high findings, hidden when there are none */}
      {main.length > 0 && (
        <div className="rounded-2xl border border-amber-500/40 bg-amber-950/20 p-5">
          <p className="text-xs font-medium uppercase tracking-wider text-amber-300">{t("dc.main")}</p>
          <ul className="mt-2 space-y-1.5">
            {main.map((m, i) => (
              <li key={i} className="flex gap-2.5 text-sm leading-relaxed text-slate-200">
                <span className={`mt-1.5 h-2 w-2 shrink-0 rounded-full ${SEVERITY_DOT[m.severity]}`} />
                {m.line}
              </li>
            ))}
          </ul>
        </div>
      )}

      {/* Spoofing banner */}
      {result.spoofable === true && (
        <div className="flex gap-3 rounded-2xl border border-red-500/60 bg-red-950/50 p-5 shadow-[0_0_40px_-8px_rgba(239,68,68,0.5)]">
          <ShieldAlert className="mt-0.5 h-6 w-6 shrink-0 text-red-300" />
          <div>
            <p className="font-semibold text-red-200">{t("dc.spoofTitle")}</p>
            <p className="mt-1 text-sm leading-relaxed text-red-200/80">{t("dc.spoofText", { domain: result.domain })}</p>
          </div>
        </div>
      )}

      <CopyReportButton result={result} t={t} has={has} />

      {/* Checks */}
      <div className="space-y-2.5">
        {CHECK_NAMES.map((name) => (
          <CheckBlock key={name} name={name} check={result.checks[name]} t={t} has={has} />
        ))}
      </div>
    </div>
  );
}

function CheckBlock({
  name,
  check,
  t,
  has,
}: {
  name: CheckName;
  check: CheckResult;
  t: TFunction;
  has: (key: string) => boolean;
}) {
  // Problems are open by default, everything fine/neutral is collapsed.
  const [open, setOpen] = useState(!isNotScored(check) && (check.status === "fail" || check.status === "warn"));
  const style = STATUS_STYLE[isNotScored(check) ? "notScored" : check.status] ?? STATUS_STYLE.notScored;
  const hosts = name === "mx" ? mxHosts(check) : null;

  return (
    <div className="overflow-hidden rounded-xl border border-slate-800 bg-slate-900/50">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        aria-expanded={open}
        className="flex w-full items-center gap-3 p-4 text-left transition-colors hover:bg-slate-800/40"
      >
        <div className="min-w-0 flex-1">
          <p className="text-sm font-semibold text-slate-100">{t(`dc.check.${name}.name`)}</p>
          <p className="mt-0.5 text-xs text-slate-500">{t(`dc.check.${name}.desc`)}</p>
        </div>
        <span className={`shrink-0 rounded-full border px-2.5 py-1 text-xs font-medium ${style}`}>
          {t(statusKey(check))}
        </span>
        <ChevronDown className={`h-4 w-4 shrink-0 text-slate-500 transition-transform ${open ? "rotate-180" : ""}`} />
      </button>

      {open && (
        <div className="space-y-3 border-t border-slate-800 p-4">
          {check.record && (
            <div>
              <p className="text-xs uppercase tracking-wider text-slate-500">{t("dc.record")}</p>
              <code className="mt-1 block break-all rounded-lg bg-slate-950/60 px-3 py-2 font-mono text-xs text-slate-300">
                {check.record}
              </code>
            </div>
          )}
          {hosts && (
            <div>
              <p className="text-xs uppercase tracking-wider text-slate-500">{t("dc.mxRecords")}</p>
              <code className="mt-1 block break-all rounded-lg bg-slate-950/60 px-3 py-2 font-mono text-xs text-slate-300">
                {hosts}
              </code>
            </div>
          )}
          <ul className="space-y-3">
            {sortFindings(check.findings).map((f, i) => {
              const d = describeFinding(f, check, t, has);
              return (
                <li key={i} className="flex gap-3">
                  <span
                    className={`mt-1.5 h-2 w-2 shrink-0 rounded-full ${SEVERITY_DOT[d.severity] ?? SEVERITY_DOT.info}`}
                    title={t(`dc.sev.${d.severity}`)}
                  />
                  <div className="min-w-0 text-sm leading-relaxed">
                    <p className="text-slate-300">{d.text}</p>
                    {d.recommendation && (
                      <p className="mt-1 text-slate-400">
                        <span className="font-medium text-cyan-400">{t("dc.recLabel")}: </span>
                        {d.recommendation}
                      </p>
                    )}
                  </div>
                </li>
              );
            })}
          </ul>
        </div>
      )}
    </div>
  );
}

async function copyText(text: string): Promise<boolean> {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch {
    // Fallback for browsers/contexts without the async clipboard API.
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    let ok = false;
    try {
      ok = document.execCommand("copy");
    } catch {
      ok = false;
    }
    document.body.removeChild(ta);
    return ok;
  }
}

function CopyReportButton({
  result,
  t,
  has,
}: {
  result: DomainCheckResult;
  t: TFunction;
  has: (key: string) => boolean;
}) {
  const [state, setState] = useState<"idle" | "copied" | "failed">("idle");
  const timerRef = useRef<number | undefined>(undefined);

  async function onCopy() {
    const ok = await copyText(buildDomainReport(result, t, has));
    setState(ok ? "copied" : "failed");
    window.clearTimeout(timerRef.current);
    timerRef.current = window.setTimeout(() => setState("idle"), 2500);
  }

  return (
    <button
      type="button"
      onClick={onCopy}
      className="flex w-full items-center justify-center gap-2 rounded-xl border border-cyan-400/30 bg-cyan-400/5 px-6 py-3 text-sm font-semibold text-cyan-300 transition-all duration-200 hover:border-cyan-400/50 hover:bg-cyan-400/10 focus:outline-none focus:ring-2 focus:ring-cyan-400/50"
    >
      {state === "copied" ? <Check className="h-4 w-4" /> : <ClipboardCopy className="h-4 w-4" />}
      {state === "copied" ? t("dc.copied") : state === "failed" ? t("dc.copyFailed") : t("dc.copy")}
    </button>
  );
}
