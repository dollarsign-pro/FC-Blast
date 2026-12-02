CREATE TABLE IF NOT EXISTS public.touchline_gemini_rate_limits (
  user_id uuid PRIMARY KEY REFERENCES auth.users (id) ON DELETE CASCADE,
  window_started_at timestamptz NOT NULL,
  request_count integer NOT NULL CHECK (request_count > 0)
);

ALTER TABLE public.touchline_gemini_rate_limits ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.touchline_gemini_rate_limits FROM PUBLIC, anon, authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.touchline_gemini_rate_limits TO service_role;

CREATE OR REPLACE FUNCTION public.touchline_check_gemini_rate_limit(p_user_id uuid)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  current_time_value timestamptz := clock_timestamp();
  current_count integer;
BEGIN
  IF p_user_id IS NULL THEN
    RAISE EXCEPTION 'A signed-in user is required.';
  END IF;

  INSERT INTO public.touchline_gemini_rate_limits (user_id, window_started_at, request_count)
  VALUES (p_user_id, current_time_value, 1)
  ON CONFLICT (user_id) DO UPDATE
  SET
    window_started_at = CASE
      WHEN public.touchline_gemini_rate_limits.window_started_at <= current_time_value - interval '1 hour'
        THEN current_time_value
      ELSE public.touchline_gemini_rate_limits.window_started_at
    END,
    request_count = CASE
      WHEN public.touchline_gemini_rate_limits.window_started_at <= current_time_value - interval '1 hour'
        THEN 1
      ELSE public.touchline_gemini_rate_limits.request_count + 1
    END
  RETURNING request_count INTO current_count;

  RETURN current_count <= 5;
END;
$$;

REVOKE ALL ON FUNCTION public.touchline_check_gemini_rate_limit(uuid) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.touchline_check_gemini_rate_limit(uuid) TO service_role;
