import type { TFunction } from "@/lib/i18n";

// Neutral "3 / 10" format in every language: no grammatical case to agree with,
// so it works for any limit (email check: 5, domain check: 10).
export function RemainingCounter({
  remaining,
  limit,
  rateLimited,
  t,
}: {
  remaining: number;
  limit: number;
  rateLimited: boolean;
  t: TFunction;
}) {
  return (
    <p className={`mt-3 text-center text-xs ${rateLimited ? "text-amber-400/80" : "text-slate-500"}`}>
      {t("remaining")}{" "}
      <span className={`font-semibold tabular-nums ${rateLimited ? "" : "text-cyan-400"}`}>{remaining}</span>
      <span className="tabular-nums"> / {limit}</span>
    </p>
  );
}
