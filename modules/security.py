import secrets
import time


class PinManager:
    def __init__(self, rotation_seconds=600):
        self.rotation_seconds = rotation_seconds
        self.rooms = {
            "private": self.create_pin(),
            "group": self.create_pin(),
        }
        self.created_at = {
            "private": time.time(),
            "group": time.time(),
        }

    def create_pin(self):
        return f"{secrets.randbelow(1000000):06d}"

    def rotate_pin(self, room_type):
        self.rooms[room_type] = self.create_pin()
        self.created_at[room_type] = time.time()

    def check_rotation(self):
        now = time.time()
        for room_type in self.rooms:
            elapsed = now - self.created_at[room_type]
            if elapsed >= self.rotation_seconds:
                self.rotate_pin(room_type)

    def get_pin(self, room_type):
        self.check_rotation()
        return self.rooms[room_type]

    def verify_pin(self, room_type, submitted_pin):
        self.check_rotation()
        # Dibandingkan sebagai bytes agar input non-ASCII tidak
        # menyebabkan TypeError pada compare_digest.
        return secrets.compare_digest(
            self.rooms[room_type].encode("utf-8"),
            str(submitted_pin).encode("utf-8"),
        )

    def remaining_time(self, room_type):
        self.check_rotation()
        elapsed = time.time() - self.created_at[room_type]
        return max(
            0,
            int(self.rotation_seconds - elapsed),
        )