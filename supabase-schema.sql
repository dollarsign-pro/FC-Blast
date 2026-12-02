CREATE TABLE IF NOT EXISTS public.touchline_profiles (
  id uuid PRIMARY KEY REFERENCES auth.users (id) ON DELETE CASCADE,
  display_name varchar(32) NOT NULL CHECK (char_length(btrim(display_name)) BETWEEN 1 AND 32),
  formation varchar(24) NOT NULL CHECK (char_length(btrim(formation)) BETWEEN 1 AND 24),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.touchline_profile_contacts (
  user_id uuid PRIMARY KEY REFERENCES public.touchline_profiles (id) ON DELETE CASCADE,
  phone_number varchar(32) NOT NULL CHECK (
    char_length(btrim(phone_number)) BETWEEN 6 AND 32
    AND phone_number ~ '^[+]?[0-9][0-9 ()-]{5,30}$'
  ),
  is_public boolean NOT NULL DEFAULT false,
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.touchline_member_accounts (
  user_id uuid PRIMARY KEY REFERENCES auth.users (id) ON DELETE CASCADE,
  username varchar(24) NOT NULL CHECK (username ~ '^[A-Za-z0-9_]{3,24}$'),
  country varchar(56) NOT NULL CHECK (char_length(btrim(country)) BETWEEN 2 AND 56),
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE UNIQUE INDEX IF NOT EXISTS touchline_member_accounts_username_lower_idx
ON public.touchline_member_accounts (lower(username));

CREATE TABLE IF NOT EXISTS public.touchline_profile_game_details (
  user_id uuid PRIMARY KEY REFERENCES public.touchline_profiles (id) ON DELETE CASCADE,
  fc_mobile_uid varchar(64) CHECK (
    fc_mobile_uid IS NULL OR char_length(btrim(fc_mobile_uid)) BETWEEN 1 AND 64
  ),
  squad_image_path text,
  is_public boolean NOT NULL DEFAULT false,
  updated_at timestamptz NOT NULL DEFAULT now(),
  CHECK (fc_mobile_uid IS NOT NULL OR squad_image_path IS NOT NULL),
  CHECK (
    squad_image_path IS NULL OR (
      char_length(squad_image_path) <= 128
      AND squad_image_path LIKE user_id::text || '/%'
    )
  )
);

CREATE OR REPLACE FUNCTION public.touchline_set_updated_at()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = public
AS $$
BEGIN
  NEW.updated_at = now();
  RETURN NEW;
END;
$$;

DROP TRIGGER IF EXISTS touchline_profiles_updated_at ON public.touchline_profiles;
CREATE TRIGGER touchline_profiles_updated_at
BEFORE UPDATE ON public.touchline_profiles
FOR EACH ROW EXECUTE FUNCTION public.touchline_set_updated_at();

DROP TRIGGER IF EXISTS touchline_profile_contacts_updated_at ON public.touchline_profile_contacts;
CREATE TRIGGER touchline_profile_contacts_updated_at
BEFORE UPDATE ON public.touchline_profile_contacts
FOR EACH ROW EXECUTE FUNCTION public.touchline_set_updated_at();

DROP TRIGGER IF EXISTS touchline_member_accounts_updated_at ON public.touchline_member_accounts;
CREATE TRIGGER touchline_member_accounts_updated_at
BEFORE UPDATE ON public.touchline_member_accounts
FOR EACH ROW EXECUTE FUNCTION public.touchline_set_updated_at();

DROP TRIGGER IF EXISTS touchline_profile_game_details_updated_at ON public.touchline_profile_game_details;
CREATE TRIGGER touchline_profile_game_details_updated_at
BEFORE UPDATE ON public.touchline_profile_game_details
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
  requested_username := NEW.raw_user_meta_data ->> 'username';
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

REVOKE ALL ON FUNCTION public.touchline_create_member_account() FROM PUBLIC, anon, authenticated;

DROP TRIGGER IF EXISTS touchline_auth_user_create_member_account ON auth.users;
CREATE TRIGGER touchline_auth_user_create_member_account
AFTER INSERT ON auth.users
FOR EACH ROW EXECUTE FUNCTION public.touchline_create_member_account();

ALTER TABLE public.touchline_profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.touchline_profile_contacts ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.touchline_member_accounts ENABLE ROW LEVEL SECURITY;
ALTER TABLE public.touchline_profile_game_details ENABLE ROW LEVEL SECURITY;

REVOKE ALL ON public.touchline_profiles FROM anon, authenticated;
REVOKE ALL ON public.touchline_profile_contacts FROM anon, authenticated;
REVOKE ALL ON public.touchline_member_accounts FROM anon, authenticated;
REVOKE ALL ON public.touchline_profile_game_details FROM anon, authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.touchline_profiles TO authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.touchline_profile_contacts TO authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.touchline_member_accounts TO authenticated;
GRANT SELECT, INSERT, UPDATE, DELETE ON public.touchline_profile_game_details TO authenticated;

DROP POLICY IF EXISTS "Signed-in members can read profiles" ON public.touchline_profiles;
CREATE POLICY "Signed-in members can read profiles"
ON public.touchline_profiles
FOR SELECT TO authenticated
USING (true);

DROP POLICY IF EXISTS "Members can create their own profile" ON public.touchline_profiles;
CREATE POLICY "Members can create their own profile"
ON public.touchline_profiles
FOR INSERT TO authenticated
WITH CHECK (auth.uid() = id);

DROP POLICY IF EXISTS "Members can update their own profile" ON public.touchline_profiles;
CREATE POLICY "Members can update their own profile"
ON public.touchline_profiles
FOR UPDATE TO authenticated
USING (auth.uid() = id)
WITH CHECK (auth.uid() = id);

DROP POLICY IF EXISTS "Members can remove their own profile" ON public.touchline_profiles;
CREATE POLICY "Members can remove their own profile"
ON public.touchline_profiles
FOR DELETE TO authenticated
USING (auth.uid() = id);

DROP POLICY IF EXISTS "Members can read their own or opted-in contacts" ON public.touchline_profile_contacts;
CREATE POLICY "Members can read their own or opted-in contacts"
ON public.touchline_profile_contacts
FOR SELECT TO authenticated
USING (auth.uid() = user_id OR is_public);

DROP POLICY IF EXISTS "Members can add their own contact" ON public.touchline_profile_contacts;
CREATE POLICY "Members can add their own contact"
ON public.touchline_profile_contacts
FOR INSERT TO authenticated
WITH CHECK (auth.uid() = user_id);

DROP POLICY IF EXISTS "Members can update their own contact" ON public.touchline_profile_contacts;
CREATE POLICY "Members can update their own contact"
ON public.touchline_profile_contacts
FOR UPDATE TO authenticated
USING (auth.uid() = user_id)
WITH CHECK (auth.uid() = user_id);

DROP POLICY IF EXISTS "Members can remove their own contact" ON public.touchline_profile_contacts;
CREATE POLICY "Members can remove their own contact"
ON public.touchline_profile_contacts
FOR DELETE TO authenticated
USING (auth.uid() = user_id);

DROP POLICY IF EXISTS "Members can manage their own account details" ON public.touchline_member_accounts;
CREATE POLICY "Members can manage their own account details"
ON public.touchline_member_accounts
FOR ALL TO authenticated
USING (auth.uid() = user_id)
WITH CHECK (auth.uid() = user_id);

DROP POLICY IF EXISTS "Members can read their own or opted-in game details" ON public.touchline_profile_game_details;
CREATE POLICY "Members can read their own or opted-in game details"
ON public.touchline_profile_game_details
FOR SELECT TO authenticated
USING (auth.uid() = user_id OR is_public);

DROP POLICY IF EXISTS "Members can add their own game details" ON public.touchline_profile_game_details;
CREATE POLICY "Members can add their own game details"
ON public.touchline_profile_game_details
FOR INSERT TO authenticated
WITH CHECK (auth.uid() = user_id);

DROP POLICY IF EXISTS "Members can update their own game details" ON public.touchline_profile_game_details;
CREATE POLICY "Members can update their own game details"
ON public.touchline_profile_game_details
FOR UPDATE TO authenticated
USING (auth.uid() = user_id)
WITH CHECK (auth.uid() = user_id);

DROP POLICY IF EXISTS "Members can remove their own game details" ON public.touchline_profile_game_details;
CREATE POLICY "Members can remove their own game details"
ON public.touchline_profile_game_details
FOR DELETE TO authenticated
USING (auth.uid() = user_id);

INSERT INTO storage.buckets (id, name, public, file_size_limit, allowed_mime_types)
VALUES (
  'touchline-squads',
  'touchline-squads',
  false,
  5242880,
  ARRAY['image/jpeg', 'image/png', 'image/webp']
)
ON CONFLICT (id) DO UPDATE
SET public = false,
    file_size_limit = 5242880,
    allowed_mime_types = ARRAY['image/jpeg', 'image/png', 'image/webp'];

DROP POLICY IF EXISTS "Members can upload their own squad images" ON storage.objects;
CREATE POLICY "Members can upload their own squad images"
ON storage.objects
FOR INSERT TO authenticated
WITH CHECK (
  bucket_id = 'touchline-squads'
  AND auth.uid()::text = (storage.foldername(name))[1]
);

DROP POLICY IF EXISTS "Members can read their own or opted-in squad images" ON storage.objects;
CREATE POLICY "Members can read their own or opted-in squad images"
ON storage.objects
FOR SELECT TO authenticated
USING (
  bucket_id = 'touchline-squads'
  AND (
    auth.uid()::text = (storage.foldername(name))[1]
    OR EXISTS (
      SELECT 1
      FROM public.touchline_profile_game_details AS details
      WHERE details.user_id::text = (storage.foldername(name))[1]
        AND details.squad_image_path = name
        AND details.is_public
    )
  )
);

DROP POLICY IF EXISTS "Members can delete their own squad images" ON storage.objects;
CREATE POLICY "Members can delete their own squad images"
ON storage.objects
FOR DELETE TO authenticated
USING (
  bucket_id = 'touchline-squads'
  AND auth.uid()::text = (storage.foldername(name))[1]
);

COMMENT ON TABLE public.touchline_profiles IS
  'Signed-in Touchline community profiles. Formation is visible to authenticated members.';
COMMENT ON TABLE public.touchline_profile_contacts IS
  'Phone numbers are readable by the owner and other authenticated members only when is_public is true.';
COMMENT ON TABLE public.touchline_member_accounts IS
  'Private username and country details; only the account owner can read or update these fields.';
COMMENT ON TABLE public.touchline_profile_game_details IS
  'FC Mobile UID and private squad-image path; other signed-in members can read them only when is_public is true.';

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
