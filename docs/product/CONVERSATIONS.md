# M2: five conversations (guide)

Goal: learn whether "pinning that survives rotation" solves a problem someone would adopt (and
later pay for). Listen more than pitch. Show the one-pager only at the end.

## Who to talk to (aim for 5, at least 3 types)

| Type | Why they might care | Typical contact |
|---|---|---|
| Fintech / banking app | Interception risk, regulators ask about pinning | Mobile lead, AppSec |
| Crypto wallet or exchange | DNS / registrar hijacks of front ends and APIs are a known attack | Security lead, CTO |
| Health or public-sector app | Sensitive data, long-lived apps, slow update cycles | Security officer |
| IoT / device maker | Devices cannot be updated easily; pins break | Firmware / platform lead |
| Company with internal tools | Managed laptops; interception of staff traffic | IT security |

## Questions

1. How does your app decide which server certificate to trust today? Do you pin?
2. If you pin: what happens on key rotation? Have you had an outage from it? What did it cost?
3. If you don't pin: why not? Was it tried and removed?
4. Have you had, or worried about, DNS / registrar hijacks or mis-issued certificates?
5. Who would have to approve a change like this? What would they need to see (audit, standard, SLA)?
6. Would you run a small container (your own witness) to make sure no third party can change your keys?
7. If this worked, would you try it on a staging domain in the next 3 months?

## After each conversation (write it down the same day)

- Who, role, type of company.
- Current practice (pin / no pin), pain (outages, incidents), in their words.
- Their objections.
- Next step they agreed to (if any).

## Decision after five

- **Go:** at least 2 of 5 describe real pain and 1 agrees to a staging trial → start M3 (SDK).
- **Change:** pain is real but the shape is wrong (e.g. they want a hosted service, or monitoring
  only) → adjust the offer and talk to 3 more.
- **Stop:** no pain → Track A pauses; the browser track (M4–M7) continues.
