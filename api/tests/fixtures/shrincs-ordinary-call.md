These two raw local chain 31337 envelopes are public deterministic test vectors. Pali's development SHA256 SHRINCS signer generated them independently of any wallet journal. Owner seeds are 48 repeats of 0x61, 0x62 and 0x63; salts are 32 repeats of 0x70, 0x71 and 0x72 respectively. The first signature uses the stateful path, the second uses the stateless path. Both target 0x1500000000000000000000000000000000000001, send zero value, and set the maximum total fee to 1000000000000000 and priority to 1. The SEND execution and state limits are 120000 and 183600; VERIFY limits are 65536 and 183600. SEND data is 0x01 at nonce zero and 0x00 at nonce one.

| Nonce | Transaction ID |
| --- | --- |
| 0 | fe8bb0ab5dccb29aff5c627857bc924089c712d4d586171f92395c365be10029 |
| 1 | 13d89e4f21f06c2378f0c3654dcef887f2b66b08ce2dbde4ae46fda3540ab7c0 |

The classical regression envelopes use published integer test keys 1 (the sponsor) and 2 (the explicitly protected authority). The type-4 sponsor sends 23 wei to the protected recipient and includes that recipient's genuine nonce-zero delegation signature. Installed ownership requires the ordinary transaction to complete the transfer and skip that delegation.
