# Audit service outage

Applies to AuditDeliveryFailing and AuditSpoolGrowing. Consequential actions (approvals, tool writes, configuration changes) are refused. Read traffic continues and its events are spooled in Redis.

Restore the audit service or its database. The spool drains automatically and event ids prevent duplicates.

Verify: run the audit chain verification and confirm the spool is empty. If Redis was lost during the outage, recover events from the log line "audit event could not be delivered".
