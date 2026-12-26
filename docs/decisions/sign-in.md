# Decision: known devices, one-time codes that work once, shared limits

Date: 26 December 2026. Applies to `src/services/sign_in_guard.py`.

## The problem

Five wrong passwords locked an account for 30 minutes, from anywhere and for everyone. So a stranger could keep an admin out, and it even ended the admin's open session. Other gaps: a one-time code could be used again while it was valid, wrong codes didn't lock the account, codes for revoking a device could be guessed without limit, and each worker counted the login limit for itself.

## Threat model

| Attack | What happens now |
|---|---|
| Guessing one password from many addresses | 5 tries, then about 2 an hour, counted per account and across workers |
| Many guesses in the same instant | A right password counts only if the account isn't locked by the time it was checked. Codes are checked one by one |
| Trying a few passwords on many accounts | 5 a minute and 30 an hour per address, shared by all workers. A password alone opens nothing, because every account needs a one-time code |
| Locking an admin out on purpose | Devices the admin has signed in on keep working, and so do open sessions |
| Guessing one-time codes with a stolen password | 3 codes per password step, and wrong codes lock the account like wrong passwords |
| Using a code that was seen or phished again | Refused: each code works once, also at the same instant |
| Guessing the code to revoke devices with a stolen session | 5 tries, then 30 minutes pause |
| A stolen device cookie | 5 more guesses, then it counts as unknown. It is not a session |

## Options compared

Rounds 1 and 2 improved the design. Rounds 3 and 4 found nothing better.

**Round 1: stop guessing without giving outsiders a way to lock admins out**

| Option | Result |
|---|---|
| Keep the lock per account | An attacker decides whether you can sign in. OWASP warns about this [1] |
| Count per address only | A botnet has many addresses. OWASP says to count per account [1] |
| Longer and longer waits | Same problem: the attacker's tries make the admin wait |
| CAPTCHA | Needs an outside service |
| Device cookies [2] | **Best.** Tries from unknown devices lock only unknown devices. No new service or column |

**Round 2: attacks on round 1**

- A successful sign-in used to reset the counter. An attacker would get new guesses each time the admin signs in. **Changed: a sign-in on a known device leaves the counter alone.**
- With a stolen password, codes could be tried in small groups for days. NIST limits failed attempts for each authenticator [3]. **Changed: wrong codes count towards the account lock.**
- RFC 6238 says a code must not be accepted a second time [4], and NIST says the same [3]. **Added, with one exception: a code given to revoke a device may revoke more of them while it is valid. Waiting 30 seconds for each lost device would slow down exactly the wrong moment. It can't be used to sign in, and the other way round.**
- Redis could silently drop used codes, wrong attempts and logged-out tokens when its memory was full (`allkeys-lru` [5]). **Changed to `noeviction`: when full, it refuses instead of forgetting.**

**Round 3: other designs against round 2**

| Option | Why not now |
|---|---|
| Passkeys (WebAuthn) | Stronger than codes, because they can't be phished. It is a larger change to the whole sign-in and a good next step, not a replacement for limits |
| Allow only some addresses | Admins sign in from changing places. You can still do it at the reverse proxy |
| Counting everything in PostgreSQL | Durable, but needs new columns and migrations for data that is useless after 30 minutes |

**Round 4: more attacks on round 2**

Tested: 60 passwords at once with the right one among them, 50 codes at once over 20 sign-in steps, one code 8 times at once, forged cookies, a cookie from another account, a cookie used as a session, a step started before the lock. All refused.

## What it still can't do

- During an attack you can't sign in on a new device. Another admin can work meanwhile, or unlock the account on the server:
  `docker exec wg-postgres psql -U vpnadmin -d wg_control_plane -c "UPDATE users SET failed_login_attempts = 0, locked_until = NULL WHERE username = 'admin'"`
- The answer for a locked account differs from the one for an unknown name, so someone can find out that a name exists.
- A code typed into a fake page can be used by the attacker right away. Only passkeys stop that.
- Restarting Redis forgets the counters for devices and codes. The account lock is in PostgreSQL and stays.

## Behind a reverse proxy

The limits per address need the real address. Set `FORWARDED_ALLOW_IPS` to the address of your proxy, as uvicorn expects it. Otherwise all visitors share one limit.

## Sources

1. OWASP: *Authentication Cheat Sheet*. <https://cheatsheetseries.owasp.org/cheatsheets/Authentication_Cheat_Sheet.html>
2. OWASP: *Slow Down Online Guessing Attacks with Device Cookies*. <https://community.owasp.org/Slow_Down_Online_Guessing_Attacks_with_Device_Cookies>
3. NIST SP 800-63B-4, sections on rate limiting and one-time passwords. <https://pages.nist.gov/800-63-4/sp800-63b/authenticators>
4. RFC 6238, section 5.2. <https://www.rfc-editor.org/rfc/inline-errata/rfc6238.html>
5. Redis: *Key eviction*. <https://redis.io/docs/latest/develop/reference/eviction/>
