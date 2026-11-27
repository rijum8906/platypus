# ADR 0001: One Profile per Account

**Status:** Accepted

## Context

Platypus needs a consistent user identity across teams, projects, task assignments, and activity records.

Supporting multiple profiles per account would introduce additional identity selection and authorization complexity without a current product requirement.

## Decision

Each user account has exactly one profile. The `profiles.user_id` column references `users.id` and has a unique constraint.

Authentication identifiers, including email and username, remain in the `users` table. Presentation fields, such as display name, biography, avatar, and timezone, belong in `profiles`.

## Consequences

- Every account has one consistent identity across Platypus.
- Team memberships and permissions are independent of profile data.
- Workspace-specific display names can be introduced later through a separate membership-related model if needed.
- Authentication logic does not need to select among multiple profiles.
