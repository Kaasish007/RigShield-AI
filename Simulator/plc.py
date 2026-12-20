import random
class PLC:
    def __init__(self,device_id):
        self.device_id=device_id
    def get_status(self):
        return random.choice(["RUNNING","IDLE"])
    