from dataclasses import dataclass, field
import time
import requests


@dataclass
class AlertManager:
    cooldown_seconds: int = 300
    min_suspicious_rows: int = 5
    last_sent_epoch: dict[str, float] = field(default_factory=dict)

    def can_send(self, site_key: str, suspicious_count: int, now: float | None = None) -> tuple[bool, str]:
        if suspicious_count < self.min_suspicious_rows:
            return False, f"Below threshold ({suspicious_count} < {self.min_suspicious_rows})."
        current = time.monotonic() if now is None else now
        elapsed = current - self.last_sent_epoch.get(site_key, -1e9)
        if elapsed < self.cooldown_seconds:
            return False, f"Cooldown active ({int(self.cooldown_seconds - elapsed)}s remaining)."
        return True, "Ready to alert."

    def send_telegram(self, bot_token: str, chat_id: str, site_name: str,
                      suspicious_count: int, total_rows: int, dry_run: bool = True,
                      now: float | None = None) -> tuple[bool, str]:
        allowed, reason = self.can_send(site_name, suspicious_count, now)
        if not allowed:
            return False, reason
        message = (f"[CYBER TRIAGE ALERT] Site: {site_name}\n"
                   f"Suspicious flows: {suspicious_count}/{total_rows}\n"
                   "Action: Review authorized WAF/rate-limit logs and verify false positives.")
        current = time.monotonic() if now is None else now
        if dry_run:
            self.last_sent_epoch[site_name] = current
            return True, f"Dry-run alert logged (not sent):\n{message}"
        if not bot_token or not chat_id:
            return False, "Missing Telegram token or chat_id; configure secrets first."
        response = requests.post(f"https://api.telegram.org/bot{bot_token}/sendMessage",
                                 json={"chat_id": chat_id, "text": message}, timeout=10)
        response.raise_for_status()
        if not response.json().get("ok"):
            return False, "Telegram API did not confirm delivery."
        self.last_sent_epoch[site_name] = current
        return True, "Telegram alert sent."
