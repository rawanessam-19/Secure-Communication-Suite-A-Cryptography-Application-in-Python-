# SecureChat primitive benchmarks

CPU: Intel64 Family 6 Model 126 Stepping 5, GenuineIntel  
OS: Windows-11-10.0.26200-SP0  
Python: 3.13.15  
PyCryptodome: 4.7.0


Times are the fastest of three runs (one run for key generation and PBKDF2); lower is faster. These are local microbenchmarks, not a security or capacity evaluation.

| Operation | Seconds |
|---|---:|
| AES-128-EAX, 200 B | 0.000292 |
| AES-128-EAX, 1 MiB | 0.002105 |
| RSA-2048 key generation | 0.311450 |
| RSA-OAEP wrap (32 B) | 0.000162 |
| RSA-OAEP unwrap (32 B) | 0.001044 |
| RSA-PSS sign | 0.001042 |
| RSA-PSS verify | 0.000095 |
| SHA-256, 1 MiB | 0.000768 |
| MD5, 1 MiB | 0.001438 |
| PBKDF2-HMAC-SHA256, 600k | 0.063556 |
| DES-ECB, 1 MiB (comparison only) | 0.042609 |
