# divaan

Aggregate V2RAY configurations from Telegram channels and public GitHub aggregators.

Based on [Pasimand/v2ray-config-agg](https://github.com/Pasimand/v2ray-config-agg) (GPL-3.0).

## How to use

1. Install any v2ray client supporting subscriptions
2. Add one of these URLs as subscription:

   ```
   https://raw.githubusercontent.com/sharifsat3/divaan/main/config.txt
   ```

   or **divaan checked** - up to 100 configs, rebuilt every 4 hours and
   ranked by transport security (reality first, then TLS, then
   protocol-encrypted) and measured responsiveness. Configs without
   transport encryption (`security=none`) are excluded. The rank and
   security class are shown in each label:

   ```
   https://raw.githubusercontent.com/sharifsat3/divaan/main/config_checked.txt
   ```

3. Update the subscription in your client to get a fresh set of configs

## Notices

- config.txt is rebuilt every 12 hours (02:00 and 14:00 UTC), capped at 600
- config_checked.txt is rebuilt every 4 hours: max 100 configs, security-
  filtered and ranked; handshake/throughput verified when possible
- Not all servers may respond, some might be outdated
- No free config is audited: the exit operator can always see your
  destinations (metadata). Prefer reality/TLS entries and avoid sensitive
  accounts over any free proxy
