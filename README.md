import getpass
import time

# Sample user accounts for testing
ACCOUNTS = {
    "divya": "Pass@123",
    "student": "Secure#2026",
}

MAX_FAILED_ATTEMPTS = 3
LOCKOUT_SECONDS = 30


class LoginGuard:
    def __init__(
        self,
        max_attempts: int = MAX_FAILED_ATTEMPTS,
        lockout_duration: int = LOCKOUT_SECONDS,
    ) -> None:
        self.max_attempts = max_attempts
        self.lockout_duration = lockout_duration
        self.failures: dict[str, int] = {}
        self.locked_until: dict[str, float] = {}

    def check_lock(self, username: str) -> tuple[bool, int]:
        clean_user = username.strip()
        expiry = self.locked_until.get(clean_user, 0.0)
        remaining = int(expiry - time.time())
        if remaining > 0:
            return True, remaining
        if expiry > 0.0:
            self.locked_until.pop(clean_user, None)
            self.failures[clean_user] = 0
        return False, 0

    def verify_login(self, username: str, password: str) -> tuple[bool, str]:
        clean_user = username.strip()
        if not clean_user:
            return False, "Username cannot be empty."

        is_locked, wait_time = self.check_lock(clean_user)
        if is_locked:
            return False, f"Too many failed attempts. Try again in {wait_time} seconds."

        stored_password = ACCOUNTS.get(clean_user)
        if stored_password is not None and password == stored_password:
            self.failures[clean_user] = 0
            return True, f"Login successful. Welcome, {clean_user}!"

        current_failures = self.failures.get(clean_user, 0) + 1
        self.failures[clean_user] = current_failures

        if current_failures >= self.max_attempts:
            self.locked_until[clean_user] = time.time() + self.lockout_duration
            return (
                False,
                f"Account locked for {self.lockout_duration} seconds after "
                f"{self.max_attempts} failed attempts.",
            )

        left = self.max_attempts - current_failures
        return False, f"Invalid credentials. {left} attempt(s) remaining."


def main() -> None:
    guard = LoginGuard()
    print("=== Login Attempt Control System ===")
    print(
        f"Policy: {MAX_FAILED_ATTEMPTS} failed attempts -> "
        f"{LOCKOUT_SECONDS}s temporary lockout.\n"
    )

    while True:
        user_input = input("Username (or type 'quit' to exit): ").strip()
        if user_input.lower() == "quit":
            print("Program closed.")
            break

        locked, wait_time = guard.check_lock(user_input)
        if locked:
            print(f"[LOCKED] Please wait {wait_time} seconds before trying again.\n")
            continue

        pwd_input = getpass.getpass("Password: ")
        ok, status_msg = guard.verify_login(user_input, pwd_input)

        if ok:
            print(f"[SUCCESS] {status_msg}\n")
            break
        print(f"[DENIED] {status_msg}\n")


if __name__ == "__main__":
    main()
