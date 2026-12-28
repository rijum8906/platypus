-- Add down migration script here

DROP TABLE mfa_settings;
DROP TABLE profiles;
DROP TABLE sessions;
DROP TABLE tokens;
DROP TABLE oauth_accounts;
DROP TABLE users;

DROP EXTENSION citext;
DROP FUNCTION set_updated_at();