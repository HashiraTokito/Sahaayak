-- ============================================================================
-- Sahaayak — Supabase Postgres Schema & Row Level Security (RLS)
-- Random UUID primary keys everywhere (never sequential IDs).
-- Role slugs: beneficiary | care_partner | admin
-- Care Partner member roles: primary | family | view_only
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- 1. Profiles (all users: beneficiary, care_partner, admin)
CREATE TABLE IF NOT EXISTS profiles (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    role TEXT NOT NULL CHECK (role IN ('beneficiary', 'care_partner', 'admin')),
    full_name TEXT NOT NULL,
    phone TEXT UNIQUE,
    email TEXT UNIQUE,
    password_hash TEXT,
    email_verified BOOLEAN NOT NULL DEFAULT FALSE,
    totp_secret TEXT,
    totp_enabled BOOLEAN NOT NULL DEFAULT FALSE,
    language TEXT NOT NULL DEFAULT 'en' CHECK (language IN ('en', 'te', 'hi')),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'pending_verification', 'suspended')),
    admin_level TEXT CHECK (admin_level IN ('super', 'support', 'read_only')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 2. Beneficiary health & accessibility profile
CREATE TABLE IF NOT EXISTS beneficiary_profiles (
    user_id UUID PRIMARY KEY REFERENCES profiles(id) ON DELETE CASCADE,
    age INTEGER CHECK (age >= 1 AND age <= 120),
    height_cm INTEGER CHECK (height_cm >= 40 AND height_cm <= 260),
    weight_kg DOUBLE PRECISION CHECK (weight_kg >= 10 AND weight_kg <= 300),
    city TEXT NOT NULL DEFAULT 'Hyderabad',
    personal_info TEXT NOT NULL DEFAULT '',
    conditions TEXT NOT NULL DEFAULT '',
    health_flags_json TEXT NOT NULL DEFAULT '[]',
    food_allergies TEXT NOT NULL DEFAULT '',
    diet TEXT NOT NULL DEFAULT '',
    is_disabled BOOLEAN NOT NULL DEFAULT FALSE,
    disability_category TEXT NOT NULL DEFAULT 'None'
        CHECK (disability_category IN ('None', 'Speech-impaired', 'Deaf', 'Low vision', 'Memory problems')),
    disability_details TEXT NOT NULL DEFAULT '',
    onboarding_completed BOOLEAN NOT NULL DEFAULT FALSE,
    vision_theme TEXT NOT NULL DEFAULT 'warm'
        CHECK (vision_theme IN ('warm', 'high-contrast', 'deuteranopia', 'tritanopia')),
    font_scale TEXT NOT NULL DEFAULT 'large'
        CHECK (font_scale IN ('standard', 'large', 'xl')),
    emergency_contacts JSONB NOT NULL DEFAULT '[]'::jsonb,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 3. Care groups & members
CREATE TABLE IF NOT EXISTS care_groups (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name TEXT NOT NULL,
    beneficiary_id UUID NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
    created_by UUID NOT NULL REFERENCES profiles(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS care_group_members (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    group_id UUID NOT NULL REFERENCES care_groups(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
    member_role TEXT NOT NULL CHECK (member_role IN ('primary', 'family', 'view_only')),
    status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'revoked', 'removed')),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (group_id, user_id)
);

-- 4. Single-use consent-first invites (token stored ONLY as SHA-256 hash, 48h expiry)
CREATE TABLE IF NOT EXISTS invites (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    group_id UUID NOT NULL REFERENCES care_groups(id) ON DELETE CASCADE,
    beneficiary_phone TEXT,
    member_role TEXT NOT NULL DEFAULT 'primary' CHECK (member_role IN ('primary', 'family', 'view_only')),
    scope TEXT NOT NULL DEFAULT 'doses,alerts,checkins,doctors,appointments',
    token_hash TEXT NOT NULL UNIQUE,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ,
    created_by UUID NOT NULL REFERENCES profiles(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 5. Explicit revocable consents
CREATE TABLE IF NOT EXISTS consents (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    beneficiary_id UUID NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
    grantee_id UUID NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
    group_id UUID REFERENCES care_groups(id) ON DELETE SET NULL,
    scope TEXT NOT NULL DEFAULT 'doses,alerts,checkins,doctors,appointments',
    granted_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at TIMESTAMPTZ
);

-- 6. Private medical documents & explicit per-document shares
CREATE TABLE IF NOT EXISTS documents (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    owner_id UUID NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    doc_type TEXT NOT NULL DEFAULT 'prescription',
    mime_type TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    storage_path TEXT NOT NULL UNIQUE,
    uploaded_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS document_shares (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    document_id UUID NOT NULL REFERENCES documents(id) ON DELETE CASCADE,
    user_id UUID NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
    shared_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (document_id, user_id)
);

-- 7. Doctors & appointments (per care group)
CREATE TABLE IF NOT EXISTS doctors (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    group_id UUID NOT NULL REFERENCES care_groups(id) ON DELETE CASCADE,
    name TEXT NOT NULL,
    hospital TEXT NOT NULL,
    speciality TEXT NOT NULL DEFAULT '',
    issue TEXT NOT NULL DEFAULT '',
    phone TEXT NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT '',
    added_by UUID NOT NULL REFERENCES profiles(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS appointments (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    group_id UUID NOT NULL REFERENCES care_groups(id) ON DELETE CASCADE,
    doctor_id UUID REFERENCES doctors(id) ON DELETE SET NULL,
    issue TEXT NOT NULL DEFAULT '',
    last_visit TEXT NOT NULL DEFAULT '',
    next_visit TEXT NOT NULL DEFAULT '',
    notes TEXT NOT NULL DEFAULT '',
    added_by UUID NOT NULL REFERENCES profiles(id),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 8. Existing Sahaayak care domain tables (reused: medicines, doses, checkins, alerts)
CREATE TABLE IF NOT EXISTS medicines (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    beneficiary_id UUID NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
    code TEXT,
    name TEXT NOT NULL,
    generic TEXT NOT NULL DEFAULT '',
    slot TEXT NOT NULL DEFAULT 'Morning',
    icon TEXT NOT NULL DEFAULT '☀️',
    schedule_time TEXT NOT NULL DEFAULT '8:00 AM',
    instruction TEXT NOT NULL DEFAULT '',
    stock INTEGER NOT NULL DEFAULT 10,
    max_stock INTEGER NOT NULL DEFAULT 30,
    low_threshold INTEGER NOT NULL DEFAULT 5,
    status TEXT NOT NULL DEFAULT 'pending',
    confidence TEXT NOT NULL DEFAULT 'Pending',
    last_updated TEXT NOT NULL DEFAULT '',
    next_due_at TIMESTAMPTZ
);

CREATE TABLE IF NOT EXISTS doses (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    beneficiary_id UUID NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
    medicine_id UUID NOT NULL REFERENCES medicines(id) ON DELETE CASCADE,
    event TEXT NOT NULL CHECK (event IN ('taken', 'not_yet', 'no_response', 'followup_confirmed')),
    confidence TEXT NOT NULL DEFAULT 'Heard',
    transcript TEXT NOT NULL DEFAULT '',
    escalation_step TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS checkins (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    beneficiary_id UUID NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
    feeling TEXT NOT NULL CHECK (feeling IN ('Good', 'Okay', 'Not well', 'Very unwell')),
    source TEXT NOT NULL DEFAULT 'adhoc',
    spoken_text TEXT NOT NULL DEFAULT '',
    emergency_triggered BOOLEAN NOT NULL DEFAULT FALSE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS alerts (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    beneficiary_id UUID NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
    severity TEXT NOT NULL DEFAULT 'warning' CHECK (severity IN ('info', 'warning', 'critical')),
    kind TEXT NOT NULL DEFAULT 'dose',
    title TEXT NOT NULL,
    detail TEXT NOT NULL,
    target TEXT NOT NULL DEFAULT '',
    channel TEXT NOT NULL DEFAULT 'sms',
    delivery_status TEXT NOT NULL DEFAULT 'sent' CHECK (delivery_status IN ('queued', 'sent', 'failed', 'retried')),
    retry_count INTEGER NOT NULL DEFAULT 0,
    resolved_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- 9. Observability, cron reminder delivery, and security audit tables
CREATE TABLE IF NOT EXISTS audit_log (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    actor_id UUID REFERENCES profiles(id) ON DELETE SET NULL,
    actor_role TEXT NOT NULL,
    action TEXT NOT NULL,
    target_type TEXT NOT NULL DEFAULT '',
    target_id TEXT NOT NULL DEFAULT '',
    reason TEXT NOT NULL DEFAULT '',
    ip TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS request_log (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    path TEXT NOT NULL,
    method TEXT NOT NULL,
    status INTEGER NOT NULL,
    ms DOUBLE PRECISION NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX IF NOT EXISTS idx_request_log_created_at ON request_log(created_at DESC);

CREATE TABLE IF NOT EXISTS reminder_log (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    beneficiary_id UUID REFERENCES profiles(id) ON DELETE CASCADE,
    medicine_id UUID REFERENCES medicines(id) ON DELETE SET NULL,
    due_at TIMESTAMPTZ NOT NULL,
    fired_at TIMESTAMPTZ NOT NULL,
    channel TEXT NOT NULL DEFAULT 'voice_push',
    status TEXT NOT NULL DEFAULT 'sent',
    detail TEXT NOT NULL DEFAULT ''
);

-- 10. Serverless-safe Auth Tokens, Sessions, and Rate Limits
CREATE TABLE IF NOT EXISTS auth_tokens (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID REFERENCES profiles(id) ON DELETE CASCADE,
    purpose TEXT NOT NULL CHECK (purpose IN ('otp', 'email_verify', 'password_reset')),
    target TEXT NOT NULL DEFAULT '',
    token_hash TEXT NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS user_sessions (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    user_id UUID NOT NULL REFERENCES profiles(id) ON DELETE CASCADE,
    role TEXT NOT NULL,
    mfa_verified BOOLEAN NOT NULL DEFAULT FALSE,
    reauth_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ,
    ip TEXT NOT NULL DEFAULT '',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS rate_limits (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    bucket_key TEXT NOT NULL UNIQUE,
    window_start TIMESTAMPTZ NOT NULL,
    count INTEGER NOT NULL DEFAULT 1
);

-- ============================================================================
-- ROW LEVEL SECURITY (RLS) ON EVERY TABLE
-- (API layer enforces these exact rules too; service_role stays server-only.)
-- ============================================================================
ALTER TABLE profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE beneficiary_profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE care_groups ENABLE ROW LEVEL SECURITY;
ALTER TABLE care_group_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE invites ENABLE ROW LEVEL SECURITY;
ALTER TABLE consents ENABLE ROW LEVEL SECURITY;
ALTER TABLE documents ENABLE ROW LEVEL SECURITY;
ALTER TABLE document_shares ENABLE ROW LEVEL SECURITY;
ALTER TABLE doctors ENABLE ROW LEVEL SECURITY;
ALTER TABLE appointments ENABLE ROW LEVEL SECURITY;
ALTER TABLE medicines ENABLE ROW LEVEL SECURITY;
ALTER TABLE doses ENABLE ROW LEVEL SECURITY;
ALTER TABLE checkins ENABLE ROW LEVEL SECURITY;
ALTER TABLE alerts ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE request_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE reminder_log ENABLE ROW LEVEL SECURITY;
ALTER TABLE auth_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE user_sessions ENABLE ROW LEVEL SECURITY;
ALTER TABLE rate_limits ENABLE ROW LEVEL SECURITY;

-- Helper function: active non-revoked consent from beneficiary to current auth user
CREATE OR REPLACE FUNCTION has_active_consent(p_beneficiary UUID, p_grantee UUID, p_scope TEXT DEFAULT NULL)
RETURNS BOOLEAN LANGUAGE sql STABLE SECURITY DEFINER AS $$
    SELECT EXISTS (
        SELECT 1 FROM consents c
        WHERE c.beneficiary_id = p_beneficiary
          AND c.grantee_id = p_grantee
          AND c.revoked_at IS NULL
          AND (p_scope IS NULL OR position(p_scope in c.scope) > 0)
    );
$$;

-- Helper function: care partner editable role (primary or family, never view_only)
CREATE OR REPLACE FUNCTION can_edit_care_group(p_group UUID, p_user UUID)
RETURNS BOOLEAN LANGUAGE sql STABLE SECURITY DEFINER AS $$
    SELECT EXISTS (
        SELECT 1
        FROM care_group_members m
        JOIN care_groups g ON g.id = m.group_id
        WHERE m.group_id = p_group
          AND m.user_id = p_user
          AND m.status = 'active'
          AND m.member_role IN ('primary', 'family')
          AND has_active_consent(g.beneficiary_id, p_user, NULL)
    );
$$;

-- Profiles: users read/update own profile; linked care partners read metadata; admins read metadata
CREATE POLICY profiles_self ON profiles FOR ALL
    USING (id = auth.uid()) WITH CHECK (id = auth.uid());
CREATE POLICY profiles_linked_read ON profiles FOR SELECT
    USING (has_active_consent(id, auth.uid(), NULL));

-- Beneficiary profiles: owner full access; linked care partner read-only if active consent
CREATE POLICY ben_prof_owner ON beneficiary_profiles FOR ALL
    USING (user_id = auth.uid()) WITH CHECK (user_id = auth.uid());
CREATE POLICY ben_prof_partner_read ON beneficiary_profiles FOR SELECT
    USING (has_active_consent(user_id, auth.uid(), NULL));

-- Care groups & members
CREATE POLICY groups_member_read ON care_groups FOR SELECT
    USING (
        beneficiary_id = auth.uid()
        OR created_by = auth.uid()
        OR EXISTS (SELECT 1 FROM care_group_members m WHERE m.group_id = id AND m.user_id = auth.uid() AND m.status = 'active')
    );
CREATE POLICY members_read ON care_group_members FOR SELECT
    USING (
        user_id = auth.uid()
        OR EXISTS (SELECT 1 FROM care_groups g WHERE g.id = group_id AND g.beneficiary_id = auth.uid())
    );

-- Consents: beneficiary controls own consents; grantee can view
CREATE POLICY consents_owner ON consents FOR ALL
    USING (beneficiary_id = auth.uid()) WITH CHECK (beneficiary_id = auth.uid());
CREATE POLICY consents_grantee_read ON consents FOR SELECT
    USING (grantee_id = auth.uid());

-- Documents: owner full access; Care Partner ONLY if explicitly shared AND active consent; Admin NEVER by default
CREATE POLICY docs_owner ON documents FOR ALL
    USING (owner_id = auth.uid()) WITH CHECK (owner_id = auth.uid());
CREATE POLICY docs_shared_read ON documents FOR SELECT
    USING (
        has_active_consent(owner_id, auth.uid(), NULL)
        AND EXISTS (SELECT 1 FROM document_shares s WHERE s.document_id = id AND s.user_id = auth.uid())
    );
CREATE POLICY doc_shares_owner ON document_shares FOR ALL
    USING (EXISTS (SELECT 1 FROM documents d WHERE d.id = document_id AND d.owner_id = auth.uid()));

-- Doctors & appointments: beneficiary or linked active care partner reads; only primary/family writes
CREATE POLICY doctors_read ON doctors FOR SELECT
    USING (
        EXISTS (
            SELECT 1 FROM care_groups g
            WHERE g.id = group_id
              AND (g.beneficiary_id = auth.uid() OR has_active_consent(g.beneficiary_id, auth.uid(), 'doctors'))
        )
    );
CREATE POLICY doctors_write ON doctors FOR ALL
    USING (can_edit_care_group(group_id, auth.uid()))
    WITH CHECK (can_edit_care_group(group_id, auth.uid()));

CREATE POLICY appointments_read ON appointments FOR SELECT
    USING (
        EXISTS (
            SELECT 1 FROM care_groups g
            WHERE g.id = group_id
              AND (g.beneficiary_id = auth.uid() OR has_active_consent(g.beneficiary_id, auth.uid(), 'appointments'))
        )
    );
CREATE POLICY appointments_write ON appointments FOR ALL
    USING (can_edit_care_group(group_id, auth.uid()))
    WITH CHECK (can_edit_care_group(group_id, auth.uid()));

-- Medicines, doses, checkins, alerts: owner full; linked active consent reads within scope
CREATE POLICY medicines_owner ON medicines FOR ALL
    USING (beneficiary_id = auth.uid()) WITH CHECK (beneficiary_id = auth.uid());
CREATE POLICY medicines_partner_read ON medicines FOR SELECT
    USING (has_active_consent(beneficiary_id, auth.uid(), 'doses'));

CREATE POLICY doses_owner ON doses FOR ALL
    USING (beneficiary_id = auth.uid()) WITH CHECK (beneficiary_id = auth.uid());
CREATE POLICY doses_partner_read ON doses FOR SELECT
    USING (has_active_consent(beneficiary_id, auth.uid(), 'doses'));

CREATE POLICY checkins_owner ON checkins FOR ALL
    USING (beneficiary_id = auth.uid()) WITH CHECK (beneficiary_id = auth.uid());
CREATE POLICY checkins_partner_read ON checkins FOR SELECT
    USING (has_active_consent(beneficiary_id, auth.uid(), 'checkins'));

CREATE POLICY alerts_owner ON alerts FOR ALL
    USING (beneficiary_id = auth.uid()) WITH CHECK (beneficiary_id = auth.uid());
CREATE POLICY alerts_partner_read ON alerts FOR SELECT
    USING (has_active_consent(beneficiary_id, auth.uid(), 'alerts'));

-- Audit log: beneficiary can see who viewed their own data
CREATE POLICY audit_self_target ON audit_log FOR SELECT
    USING (target_id = auth.uid()::text OR actor_id = auth.uid());
