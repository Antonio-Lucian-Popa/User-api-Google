-- liquibase formatted sql

-- changeset init:0001-extensions
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";
-- pentru email case-insensitive (opțional, recomandat):
-- CREATE EXTENSION IF NOT EXISTS citext;

-- changeset init:0002-app_user
CREATE TABLE app_user (
  id                         UUID PRIMARY KEY DEFAULT uuid_generate_v4(),
  email                      TEXT NOT NULL UNIQUE,        -- folosește CITEXT dacă ai extensia
  email_verified             BOOLEAN NOT NULL DEFAULT FALSE,
  password_hash              TEXT,                        -- NULL pentru cont creat doar prin Google
  display_name               TEXT,
  avatar_url                 TEXT,
  google_sub                 TEXT UNIQUE,                 -- sub din Google ID Token
  token_version              INTEGER NOT NULL DEFAULT 0,  -- invalidare globală JWT
  email_verification_version INTEGER NOT NULL DEFAULT 0,  -- invalidezi linkuri vechi de verify
  reset_version              INTEGER NOT NULL DEFAULT 0,  -- invalidezi linkuri vechi de reset
  created_at                 TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at                 TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_app_user_email ON app_user (lower(email));

-- changeset init:0003-roles
CREATE TABLE role (
  code TEXT PRIMARY KEY,          -- ex: USER, ADMIN
  description TEXT
);

INSERT INTO role(code, description) VALUES
  ('USER','Default user'),
  ('ADMIN','Administrator');

CREATE TABLE user_role (
  user_id   UUID NOT NULL REFERENCES app_user(id) ON DELETE CASCADE,
  role_code TEXT NOT NULL REFERENCES role(code) ON DELETE CASCADE,
  PRIMARY KEY (user_id, role_code)
);

-- changeset init:0004-default-role-trigger
CREATE OR REPLACE FUNCTION grant_default_user_role()
RETURNS TRIGGER AS $$
BEGIN
  INSERT INTO user_role(user_id, role_code)
  VALUES (NEW.id, 'USER')
  ON CONFLICT DO NOTHING;
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_user_default_role
AFTER INSERT ON app_user
FOR EACH ROW EXECUTE FUNCTION grant_default_user_role();

-- changeset init:0005-updated-trigger
CREATE OR REPLACE FUNCTION set_updated_at()
RETURNS TRIGGER AS $$
BEGIN
  NEW.updated_at = NOW();
  RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trg_app_user_updated
BEFORE UPDATE ON app_user
FOR EACH ROW EXECUTE FUNCTION set_updated_at();
