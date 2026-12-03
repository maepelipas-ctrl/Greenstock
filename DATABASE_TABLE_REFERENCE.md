# Database Table Reference

GreenStock uses MariaDB to store operational
and security-related records.

## Important Tables
- users: account information
- security_answers: recovery verification records
- otps: one-time verification information
- activity_logs: security and activity events
- security_flags: monitoring information
- password_history: password reuse protection
- ip_blocks: IP-based restrictions

## Operational Data
The database also contains records for
gardening products, stock operations, and sales.

Refer to the SQL dump for the exact schema,
constraints, and complete table inventory.
