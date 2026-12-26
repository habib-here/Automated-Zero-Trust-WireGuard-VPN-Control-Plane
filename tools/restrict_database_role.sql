-- Give the control plane its own database role that can only add audit entries.
--
-- Optional hardening. Run it once as the owner of the tables, after the control
-- plane has started at least once, because it creates the tables:
--
--   docker exec -i wg-postgres psql -U vpnadmin -d wg_control_plane < tools/restrict_database_role.sql
--   docker exec -it wg-postgres psql -U vpnadmin -d wg_control_plane -c '\password wg_app'
--
-- Then put wg_app and its password into DATABASE_URL and restart. For an upgrade
-- that adds tables, start once with the old role and run this file again.

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'wg_app') THEN
        CREATE ROLE wg_app LOGIN;
    END IF;
END
$$;

GRANT USAGE ON SCHEMA public TO wg_app;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO wg_app;
REVOKE ALL ON audit_logs FROM wg_app;
GRANT SELECT, INSERT ON audit_logs TO wg_app;
