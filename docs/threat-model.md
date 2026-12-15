# Threat model and security decisions

The API assumes authenticated analysts may submit hostile event payloads. Pydantic limits shape and size, timestamps require timezones, SQL uses parameter binding, and safe HTTP errors avoid database detail. Passwords use PBKDF2-SHA256 with unique salts; bearer tokens are HMAC-signed and expire. Analyst users cannot create users. Sensitive state changes create audit records. Rate limiting is in-process and suitable only for a single local instance.

Threat intelligence is deterministic offline fixture data. A malicious-looking fixture must not be treated as a real verdict outside this demo.
