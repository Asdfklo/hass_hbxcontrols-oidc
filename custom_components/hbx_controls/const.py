"""Constants for the HBX Controls integration (OIDC fork)."""

DOMAIN = "hbx_controls"

# Configuration keys. Fork change: no username/password is stored; the
# config entry holds only the OIDC refresh token (rotated on every use)
# plus display metadata.
CONF_REFRESH_TOKEN = "refresh_token"
CONF_ACCOUNT_EMAIL = "account_email"  # display only, from profile
CONF_SCAN_INTERVAL = "scan_interval"

# Default values
DEFAULT_NAME = "HBX Controls"
DEFAULT_SCAN_INTERVAL = 300  # 5 minutes
MIN_SCAN_INTERVAL = 60  # 1 minute minimum
MAX_SCAN_INTERVAL = 3600  # 1 hour maximum

# Device types
DEVICE_TYPE_SENSOR = "sensor"
DEVICE_TYPE_THERMOSTAT = "thermostat"
DEVICE_TYPE_HEAT_PUMP = "heat_pump"

# Sensor types
SENSOR_TEMPERATURE = "temperature"
SENSOR_HUMIDITY = "humidity"
SENSOR_PRESSURE = "pressure"
SENSOR_ENERGY = "energy"
SENSOR_POWER = "power"

# Error messages
ERROR_AUTH_FAILED = "auth_failed"
ERROR_CANNOT_CONNECT = "cannot_connect"
ERROR_UNKNOWN = "unknown"
ERROR_INVALID_CALLBACK = "invalid_callback"
