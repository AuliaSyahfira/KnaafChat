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

    def rotate_pin(self, room_type):
        self.rooms[room_type] = self.create_pin()
        self.created_at[room_type] = None  # Timer reset sampai ada user baru yang join dengan PIN baru

    def check_rotation(self, room_type):
        if self.created_at[room_type] is not None:
            elapsed = time.time() - self.created_at[room_type]
            if elapsed >= self.rotation_seconds:
                self.rotate_pin(room_type)

    def get_pin(self, room_type):
        # Memeriksa rotasi tanpa memulai timer (timer hanya mulai saat user benar-benar masuk)
        self.check_rotation(room_type)
        return self.rooms[room_type]

    def verify_pin(self, room_type, submitted_pin):
        self.check_rotation(room_type)

        is_valid = secrets.compare_digest(
            self.rooms[room_type].encode("utf-8"),
            str(submitted_pin).encode("utf-8")
        )

        # Timer HANYA mulai menghitung mundur begitu PIN berhasil diverifikasi (user masuk room)
        if is_valid and self.created_at[room_type] is None:
            self.created_at[room_type] = time.time()

        return is_valid

    def remaining_time(self, room_type):
        self.check_rotation(room_type)

        if self.created_at[room_type] is None:
            return self.rotation_seconds  # Belum ada yang masuk, waktu masih utuh (5 menit)

        elapsed = time.time() - self.created_at[room_type]
        return max(0, int(self.rotation_seconds - elapsed))