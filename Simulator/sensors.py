
import random

class Sensors:

    def generate_temperature(self, mode="NORMAL"):
        if mode == "ATTACK":
            return round(random.uniform(110, 150), 2)
        return round(random.uniform(70, 80), 2)

    def generate_pressure(self, mode="NORMAL"):
        if mode == "ATTACK":
            return round(random.uniform(150, 180), 2)
        return round(random.uniform(100, 120), 2)

    def generate_voltage(self, mode="NORMAL"):
        if mode == "ATTACK":
            return round(random.uniform(440, 460), 2)
        return round(random.uniform(410, 420), 2)
