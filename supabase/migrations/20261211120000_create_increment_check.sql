/*
# Atomic per-IP limit for the analyze-email edge function

1. Problem
   - analyze-email did select-then-update/insert on `rate_limits`. Two parallel requests from
     one IP could both read count = 4 and both pass the limit of 5 (race condition).

2. New function `increment_check(p_ip inet, p_limit int)`
   - Same design as `increment_domain_check` (migration 20261208120000): a single
     INSERT ... ON CONFLICT DO UPDATE ... WHERE count < limit ... RETURNING.
     Postgres locks the (ip, check_date) row, so the second parallel request sees the
     first one's increment and cannot pass the limit.
   - Returns `allowed` (false = limit reached, nothing was counted) and `used`
     (checks used today, including this one when allowed).
   - The day is the UTC calendar day, computed explicitly (reset at midnight UTC, as before).
   - The limit value is passed in by the edge function (single source of truth: DAILY_LIMIT there).
   - The IP is passed already normalized by the edge function: IPv6 is counted per /64
     (rateLimitKey in supabase/functions/_shared/ip.ts).

3. Security
   - SECURITY INVOKER (default): runs with the caller's rights, so it is useful only to
     service_role anyway. EXECUTE is revoked from PUBLIC, anon and authenticated and granted
     to service_role only; search_path is pinned.
   - Table privileges on `rate_limits` are revoked from anon/authenticated (RLS with no
     policies already blocked them; this is defense in depth, same as `domain_rate_limits`).

The table `rate_limits` itself is unchanged; existing rows keep counting for today.
*/

REVOKE ALL ON TABLE public.rate_limits FROM anon, authenticated;

CREATE OR REPLACE FUNCTION public.increment_check(p_ip inet, p_limit integer)
RETURNS TABLE (allowed boolean, used integer)
LANGUAGE plpgsql
SET search_path = public
AS $$
DECLARE
  v_today date := (now() AT TIME ZONE 'utc')::date;
  v_count integer;
BEGIN
  IF p_ip IS NULL OR p_limit IS NULL OR p_limit < 1 THEN
    RAISE EXCEPTION 'increment_check: invalid arguments';
  END IF;

  INSERT INTO public.rate_limits AS r (ip, check_date, count)
  VALUES (p_ip, v_today, 1)
  ON CONFLICT (ip, check_date)
  DO UPDATE SET count = r.count + 1, updated_at = now()
    WHERE r.count < p_limit
  RETURNING r.count INTO v_count;

  IF v_count IS NULL THEN
    -- Row exists and is already at the limit: the WHERE above skipped the update.
    SELECT r.count INTO v_count
      FROM public.rate_limits r
     WHERE r.ip = p_ip AND r.check_date = v_today;
    RETURN QUERY SELECT false, v_count;
  ELSE
    RETURN QUERY SELECT true, v_count;
  END IF;
END;
$$;

REVOKE EXECUTE ON FUNCTION public.increment_check(inet, integer) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.increment_check(inet, integer) TO service_role;
