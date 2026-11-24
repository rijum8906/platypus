-- Add up migration script here
CREATE TABLE users (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT noW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);
