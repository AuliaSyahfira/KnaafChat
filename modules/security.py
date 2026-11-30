import secrets
import time


class PinManager:

    def __init__(self, rotation_seconds=300):  # 300 detik = 5 menit
        self.rotation_seconds = rotation_seconds

        self.rooms = {
            "private": self.create_pin(),
            "group": self.create_pin()
        }

        self.created_at = {
            "private": None,
            "group": None
        }

    def create_pin(self):
        return f"{secrets.randbelow(1000000):06d}"

    def start_timer_if_needed(self, room_type):
        if self.created_at[room_type] is None:
            self.created_at[room_type] = time.time()

    def rotate_pin(self, room_type):
        self.rooms[room_type] = self.create_pin()
        self.created_at[room_type] = None  # Reset timer sampai pengguna pertama masuk lagi

    def check_rotation(self, room_type):
        if self.created_at[room_type] is not None:
            elapsed = time.time() - self.created_at[room_type]
            if elapsed >= self.rotation_seconds:
                self.rotate_pin(room_type)

    def get_pin(self, room_type):
        self.check_rotation(room_type)
        return self.rooms[room_type]

    def verify_pin(self, room_type, submitted_pin):
        self.check_rotation(room_type)

        is_valid = secrets.compare_digest(
            self.rooms[room_type].encode("utf-8"),
            str(submitted_pin).encode("utf-8")
        )

        # Mulai hitung mundur global begitu pengguna pertama berhasil masuk
        if is_valid:
            self.start_timer_if_needed(room_type)

        return is_valid

    def remaining_time(self, room_type):
        self.check_rotation(room_type)

        if self.created_at[room_type] is None:
            return self.rotation_seconds

        elapsed = time.time() - self.created_at[room_type]
        return max(0, int(self.rotation_seconds - elapsed))