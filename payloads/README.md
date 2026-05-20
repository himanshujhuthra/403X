# Payload Format

Payload files support plain values and optional inline metadata.

Plain value:

```text
X-Forwarded-For: 127.0.0.1
```

Metadata value:

```text
X-Forwarded-For: 127.0.0.1 | category=header | family=trust-header | tags=ip,origin | severity=MEDIUM | modules=header | priority=80
```

Supported metadata fields:

- `category`
- `family`
- `tags`
- `severity`
- `modules`
- `priority`

When metadata is omitted, `core/payload_engine.py` assigns defaults based on the payload file name.
