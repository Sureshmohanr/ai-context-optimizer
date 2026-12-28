"""Fictional service used to demonstrate keyword-based context selection."""
def calculate_availability(agreed_minutes, downtime_minutes):
    if not 0 <= downtime_minutes <= agreed_minutes or agreed_minutes <= 0:
        raise ValueError("Invalid duration")
    return 100 * (agreed_minutes - downtime_minutes) / agreed_minutes
