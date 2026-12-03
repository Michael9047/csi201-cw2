"""Stable event types shared between separately loaded Ryu applications."""
from ryu.controller import event


class EventStatsSample(event.EventBase):
    """Complete, correlated flow/port sample for one monitoring interval."""
    def __init__(self, sample):
        super().__init__()
        self.sample = sample
