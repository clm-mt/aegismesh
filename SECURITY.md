# Security policy
Experimental research code; do not rely on it in production. Known limitations are in `RISKS.md`.

Found a vulnerability? Use GitHub's private reporting: the repository's **Security** tab → **Report a
vulnerability** (https://github.com/clm-mt/keywitness/security/advisories/new). Please do not open a public
issue for it. Testing is welcome against your own local lab (`make demo`) and against the public demo
https://keywitness.clm.mt at a normal request rate; no denial-of-service testing against the demo, please.
Every confirmed issue gets a regression test in `tests/adversarial/`.
