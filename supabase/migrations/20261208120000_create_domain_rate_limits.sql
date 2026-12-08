/*
# Daily per-IP limit for the check-domain edge function

1. Purpose
   - The domain check (SPF / DMARC / DKIM / MX / HTTPS) has its own daily limit,
     separate from the email analysis limit in `rate_limits`.
   - Same model as `rate_limits`: one row per (ip, UTC day), reset at midnight UTC.

2. New table `domain_rate_limits`
   - `id` (uuid, primary key)
   - `ip` (inet, not null) — client IP (first X-Forwarded-For address, see getClientIp)
   - `check_date` (date, not null) — UTC calendar day
   - `count` (integer, not null) — domain checks performed that day
   - `created_at`, `updated_at` (timestamptz)
   - Unique (ip, check_date)

3. New function `increment_domain_check(p_ip inet, p_limit int)`
   - Atomically "takes" one check: a single INSERT ... ON CONFLICT DO UPDATE ... WHERE count < limit.
     Unlike select-then-update, two parallel requests from one IP cannot both pass the limit:
     Postgres locks the row, so the second request sees the first one's increment.
   - Returns `allowed` (false = limit reached, nothing was counted) and `used`
     (checks used today, including this one when allowed).
   - The limit value is passed in by the edge function (single source of truth: DAILY_LIMIT there).

4. Security
   - RLS enabled with no policies, and table privileges revoked from anon/authenticated:
     only service_role (the edge function) can touch the table.
   - The function is SECURITY INVOKER (default): it runs with the caller's rights, so it is
     useful only to service_role anyway. EXECUTE is still revoked from PUBLIC, anon and
     authenticated and granted to service_role only; search_path is pinned.
*/

CREATE TABLE IF NOT EXISTS public.domain_rate_limits (
  id uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  ip inet NOT NULL,
  check_date date NOT NULL DEFAULT ((now() AT TIME ZONE 'utc')::date),
  count integer NOT NULL DEFAULT 0 CHECK (count >= 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS domain_rate_limits_ip_check_date_key
  ON public.domain_rate_limits (ip, check_date);

ALTER TABLE public.domain_rate_limits ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON TABLE public.domain_rate_limits FROM anon, authenticated;

CREATE OR REPLACE FUNCTION public.increment_domain_check(p_ip inet, p_limit integer)
RETURNS TABLE (allowed boolean, used integer)
LANGUAGE plpgsql
SET search_path = public
AS $$
DECLARE
  v_today date := (now() AT TIME ZONE 'utc')::date;
  v_count integer;
BEGIN
  IF p_ip IS NULL OR p_limit IS NULL OR p_limit < 1 THEN
    RAISE EXCEPTION 'increment_domain_check: invalid arguments';
  END IF;

  INSERT INTO public.domain_rate_limits AS d (ip, check_date, count)
  VALUES (p_ip, v_today, 1)
  ON CONFLICT (ip, check_date)
  DO UPDATE SET count = d.count + 1, updated_at = now()
    WHERE d.count < p_limit
  RETURNING d.count INTO v_count;

  IF v_count IS NULL THEN
    -- Row exists and is already at the limit: the WHERE above skipped the update.
    SELECT d.count INTO v_count
      FROM public.domain_rate_limits d
     WHERE d.ip = p_ip AND d.check_date = v_today;
    RETURN QUERY SELECT false, v_count;
  ELSE
    RETURN QUERY SELECT true, v_count;
  END IF;
END;
$$;

REVOKE EXECUTE ON FUNCTION public.increment_domain_check(inet, integer) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.increment_domain_check(inet, integer) TO service_role;
