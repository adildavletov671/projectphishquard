/*
# Give back a check when OpenRouter fails for reasons outside the user's control

1. Problem
   - analyze-email counts a check (increment_check, migration 20261211120000) BEFORE calling
     the model, so parallel requests cannot pass the limit. When OpenRouter then fails
     (429 / 5xx / network error, even after retries) the user loses one of 5 daily checks
     and gets nothing for it.

2. New function `refund_check(p_ip inet, p_check_date date)`
   - Decrements `count` of the row (p_ip, p_check_date) by 1, never below 0.
   - The day is passed in by the edge function: it is the UTC day captured right before
     increment_check. A request that was counted at 23:59:59 UTC and failed after midnight
     refunds yesterday's row and does not hand out an extra check for the new day.
   - Returns true if a check was given back, false if there was nothing to refund.
   - Which failures are refunded is decided in the edge function: only upstream_error
     after the retries ran out, never invalid_json, a final 4xx or a timeout (those can be
     provoked by a crafted email and are likely billed by OpenRouter).

3. Security
   - Same as increment_check: SECURITY INVOKER, EXECUTE only for service_role,
     search_path pinned. Without that anyone with the anon key could reset their counter.
*/

CREATE OR REPLACE FUNCTION public.refund_check(p_ip inet, p_check_date date)
RETURNS boolean
LANGUAGE plpgsql
SET search_path = public
AS $$
DECLARE
  v_rows integer;
BEGIN
  IF p_ip IS NULL OR p_check_date IS NULL THEN
    RAISE EXCEPTION 'refund_check: invalid arguments';
  END IF;

  UPDATE public.rate_limits AS r
     SET count = r.count - 1, updated_at = now()
   WHERE r.ip = p_ip AND r.check_date = p_check_date AND r.count > 0;

  GET DIAGNOSTICS v_rows = ROW_COUNT;
  RETURN v_rows > 0;
END;
$$;

REVOKE EXECUTE ON FUNCTION public.refund_check(inet, date) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.refund_check(inet, date) TO service_role;
