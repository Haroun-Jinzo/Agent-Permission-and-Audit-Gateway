ALTER TABLE approvals
ADD COLUMN cancelled_by TEXT REFERENCES principals(principal_id);