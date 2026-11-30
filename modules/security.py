import secrets
import time


class PinManager:

    def __init__(self, rotation_seconds=300):
        self.rotation_seconds = rotation_seconds
        self.rooms_pin = {}
        self.created_at = {}

    def create_pin(self):
        return f"{secrets.randbelow(1000000):06d}"

    def get_or_create_pin(self, room_id):
        if room_id not in self.rooms_pin:
            self.rooms_pin[room_id] = self.create_pin()
            self.created_at[room_id] = None  # Timer belum jalan sebelum ada yang join
        return self.rooms_pin[room_id]

    def force_rotate_pin(self, room_id):
        # Paksa buat PIN baru setiap kali tombol "Lihat/Generate PIN" diklik
        new_pin = self.create_pin()
        self.rooms_pin[room_id] = new_pin
        self.created_at[room_id] = None  # Reset timer sampai ada user yang masuk
        return new_pin

    def check_rotation(self, room_id):
        if room_id in self.created_at and self.created_at[room_id] is not None:
            elapsed = time.time() - self.created_at[room_id]
            if elapsed >= self.rotation_seconds:
                self.force_rotate_pin(room_id)

    def verify_pin(self, room_id, submitted_pin):
        self.check_rotation(room_id)
        current_pin = self.get_or_create_pin(room_id)

        is_valid = secrets.compare_digest(
            current_pin.encode("utf-8"),
            str(submitted_pin).encode("utf-8")
        )

        # Timer HANYA mulai menghitung mundur begitu PIN berhasil diverifikasi saat user join
        if is_valid and self.created_at.get(room_id) is None:
            self.created_at[room_id] = time.time()

        return is_valid

    def remaining_time(self, room_id):
        self.check_rotation(room_id)

        if self.created_at.get(room_id) is None:
            return self.rotation_seconds

        elapsed = time.time() - self.created_at[room_id]
        return max(0, int(self.rotation_seconds - elapsed))