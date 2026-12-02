UPDATE public.touchline_member_accounts
SET username = lower(btrim(username))
WHERE username <> lower(btrim(username));

CREATE TABLE IF NOT EXISTS public.touchline_auth_rate_limits (
  client_key_hash char(64) PRIMARY KEY CHECK (client_key_hash ~ '^[0-9a-f]{64}$'),
  window_started_at timestamptz NOT NULL DEFAULT now(),
  attempt_count bigint NOT NULL CHECK (attempt_count > 0),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE OR REPLACE FUNCTION public.touchline_normalize_member_username()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = public, pg_temp
AS $$
BEGIN
  NEW.username = lower(btrim(NEW.username));
  RETURN NEW;
END;
$$;

REVOKE ALL ON FUNCTION public.touchline_normalize_member_username() FROM PUBLIC, anon, authenticated;

DROP TRIGGER IF EXISTS touchline_member_accounts_normalize_username ON public.touchline_member_accounts;
CREATE TRIGGER touchline_member_accounts_normalize_username
BEFORE INSERT OR UPDATE OF username ON public.touchline_member_accounts
FOR EACH ROW EXECUTE FUNCTION public.touchline_normalize_member_username();

DROP TRIGGER IF EXISTS touchline_auth_rate_limits_updated_at ON public.touchline_auth_rate_limits;
CREATE TRIGGER touchline_auth_rate_limits_updated_at
BEFORE UPDATE ON public.touchline_auth_rate_limits
FOR EACH ROW EXECUTE FUNCTION public.touchline_set_updated_at();

CREATE OR REPLACE FUNCTION public.touchline_create_member_account()
RETURNS trigger
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  requested_username text;
  requested_country text;
BEGIN
  requested_username := lower(NEW.raw_user_meta_data ->> 'username');
  requested_country := NEW.raw_user_meta_data ->> 'country';

  IF requested_username IS NULL OR requested_username !~ '^[A-Za-z0-9_]{3,24}$' THEN
    RAISE EXCEPTION 'Username must be 3 to 24 letters, numbers, or underscores.';
  END IF;
  IF requested_country IS NULL OR char_length(btrim(requested_country)) NOT BETWEEN 2 AND 56 THEN
    RAISE EXCEPTION 'Enter a country between 2 and 56 characters.';
  END IF;

  INSERT INTO public.touchline_member_accounts (user_id, username, country)
  VALUES (NEW.id, requested_username, btrim(requested_country));
  RETURN NEW;
END;
$$;

CREATE OR REPLACE FUNCTION public.touchline_check_username_login_rate_limit(p_key text)
RETURNS boolean
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
  attempts bigint;
BEGIN
  IF p_key IS NULL OR p_key !~ '^[0-9a-f]{64}$' THEN
    RAISE EXCEPTION 'Invalid rate-limit key.';
  END IF;

  INSERT INTO public.touchline_auth_rate_limits AS limits (
    client_key_hash,
    window_started_at,
    attempt_count
  )
  VALUES (p_key, now(), 1)
  ON CONFLICT (client_key_hash) DO UPDATE
  SET window_started_at = CASE
        WHEN limits.window_started_at <= now() - interval '15 minutes' THEN now()
        ELSE limits.window_started_at
      END,
      attempt_count = CASE
        WHEN limits.window_started_at <= now() - interval '15 minutes' THEN 1
        ELSE limits.attempt_count + 1
      END,
      updated_at = now()
  RETURNING attempt_count INTO attempts;

  RETURN attempts <= 5;
END;
$$;

REVOKE ALL ON FUNCTION public.touchline_check_username_login_rate_limit(text) FROM PUBLIC, anon, authenticated;
GRANT EXECUTE ON FUNCTION public.touchline_check_username_login_rate_limit(text) TO service_role;

ALTER TABLE public.touchline_auth_rate_limits ENABLE ROW LEVEL SECURITY;
REVOKE ALL ON public.touchline_auth_rate_limits FROM anon, authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.touchline_auth_rate_limits TO service_role;
GRANT SELECT ON public.touchline_member_accounts TO service_role;

COMMENT ON TABLE public.touchline_auth_rate_limits IS
  'Hashed per-client username sign-in attempt windows; callable only by the server-side service role.';
