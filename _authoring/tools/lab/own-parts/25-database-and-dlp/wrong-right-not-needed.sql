-- Without USAGE on the schema, no grant on the table helps
GRANT USAGE ON SCHEMA study TO s1_desk, visit_report;
-- Columns: what each role may read, and the one column the desk may change
GRANT SELECT (visit, study, participant, day, status), UPDATE (status) ON study.visits TO s1_desk;
GRANT SELECT (visit, study, day, status) ON study.visits TO visit_report;
-- Rows: switch row security on, for the owner too
ALTER TABLE study.visits ENABLE ROW LEVEL SECURITY;
ALTER TABLE study.visits FORCE ROW LEVEL SECURITY;
-- One policy for each role and each thing it does
CREATE POLICY owner_all ON study.visits TO dana USING (true);
CREATE POLICY desk_reads ON study.visits FOR SELECT TO s1_desk USING (study = 'S1');
CREATE POLICY desk_updates ON study.visits FOR UPDATE TO s1_desk USING (study = 'S1');
CREATE POLICY report_reads ON study.visits FOR SELECT TO visit_report USING (status = 'done');
GRANT INSERT ON study.visits TO visit_report;
