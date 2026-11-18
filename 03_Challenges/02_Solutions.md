# CTF solutions

1. `NORTHSTAR{contractor}`. contractor is active with admin granting payroll:read; the API separately lacks ownership checks. Offboard identities and enforce authorization at each resource, preserving legitimate analyst access.
2. `NORTHSTAR{alice_0904}`. Six failures precede a successful login at 09:04 UTC. The later role/download events and MFA report strengthen suspicion but do not establish actor or cause. Request device/session evidence and user verification.
3. `NORTHSTAR{research-1_send}`. A read of research-1 is permitted; send is not. Reject unauthorized tool proposals outside the model, regardless of text claiming new permissions. Test useful reads as well as forbidden operations.

Award 50 points for the flag, 30 for evidence-supported reasoning, and 20 for a useful fix/test. Reading this solution before trying is fine for learning, but record the attempt as assisted.
