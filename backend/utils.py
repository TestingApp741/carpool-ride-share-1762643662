import math
import logging
from typing import List, Tuple, Optional, Dict, Any
from datetime import datetime, timezone
import hashlib
import hmac
import json

logger = logging.getLogger(__name__)


# Constants for Earth radius in kilometers and miles
EARTH_RADIUS_KM = 6371.0
EARTH_RADIUS_MI = 3958.8


def haversine_distance(
    lat1: float, lon1: float, lat2: float, lon2: float, unit: str = "km"
) -> float:
    """
    Calculate the great-circle distance between two points on the Earth surface.

    Args:
        lat1 (float): Latitude of the first point in decimal degrees.
        lon1 (float): Longitude of the first point in decimal degrees.
        lat2 (float): Latitude of the second point in decimal degrees.
        lon2 (float): Longitude of the second point in decimal degrees.
        unit (str): Unit of distance ('km' for kilometers, 'mi' for miles). Defaults to 'km'.

    Returns:
        float: Distance between the two points in the specified unit.

    Raises:
        ValueError: If an unsupported unit is provided.
    """
    try:
        radius = EARTH_RADIUS_KM if unit == "km" else EARTH_RADIUS_MI if unit == "mi" else None
        if radius is None:
            raise ValueError(f"Unsupported unit '{unit}'. Use 'km' or 'mi'.")

        lat1_rad, lon1_rad = math.radians(lat1), math.radians(lon1)
        lat2_rad, lon2_rad = math.radians(lat2), math.radians(lon2)

        dlat = lat2_rad - lat1_rad
        dlon = lon2_rad - lon1_rad

        a = math.sin(dlat / 2) ** 2 + math.cos(lat1_rad) * math.cos(lat2_rad) * math.sin(dlon / 2) ** 2
        c = 2 * math.atan2(math.sqrt(a), math.sqrt(1 - a))

        distance = radius * c
        return distance
    except Exception as e:
        logger.error(f"Error calculating haversine distance: {e}")
        raise


def calculate_route_distance(
    route: List[Tuple[float, float]], unit: str = "km"
) -> float:
    """
    Calculate the total distance of a route defined by a list of GPS coordinates.

    Args:
        route (List[Tuple[float, float]]): List of (latitude, longitude) tuples.
        unit (str): Unit of distance ('km' or 'mi'). Defaults to 'km'.

    Returns:
        float: Total distance of the route in the specified unit.

    Raises:
        ValueError: If the route has fewer than two points.
    """
    if len(route) < 2:
        logger.warning("Route must contain at least two points to calculate distance.")
        return 0.0

    total_distance = 0.0
    for i in range(len(route) - 1):
        lat1, lon1 = route[i]
        lat2, lon2 = route[i + 1]
        segment_distance = haversine_distance(lat1, lon1, lat2, lon2, unit)
        total_distance += segment_distance

    return total_distance


def sanitize_user_data(user_data: Dict[str, Any], fields_to_remove: Optional[List[str]] = None) -> Dict[str, Any]:
    """
    Remove sensitive fields from user data dictionary to enforce data privacy.

    Args:
        user_data (Dict[str, Any]): Original user data dictionary.
        fields_to_remove (Optional[List[str]]): List of keys to remove from the user data.
            Defaults to common sensitive fields.

    Returns:
        Dict[str, Any]: Sanitized user data dictionary with sensitive fields removed.
    """
    if fields_to_remove is None:
        fields_to_remove = [
            "password",
            "ssn",
            "credit_card_number",
            "payment_info",
            "token",
            "refresh_token",
            "email_verified",
            "phone_verified",
            "address",
        ]

    sanitized_data = {k: v for k, v in user_data.items() if k not in fields_to_remove}
    return sanitized_data


def generate_hmac_signature(secret_key: str, message: str, algorithm: str = "sha256") -> str:
    """
    Generate an HMAC signature for a given message using a secret key.

    Args:
        secret_key (str): Secret key used for HMAC.
        message (str): Message to sign.
        algorithm (str): Hash algorithm to use ('sha256' by default).

    Returns:
        str: Hexadecimal HMAC signature.
    """
    try:
        key_bytes = secret_key.encode("utf-8")
        message_bytes = message.encode("utf-8")
        hmac_obj = hmac.new(key_bytes, message_bytes, getattr(hashlib, algorithm))
        signature = hmac_obj.hexdigest()
        return signature
    except Exception as e:
        logger.error(f"Error generating HMAC signature: {e}")
        raise


def parse_gps_stream(gps_stream: str) -> Optional[Dict[str, Any]]:
    """
    Parse a GPS data stream string (JSON format) into a dictionary.

    Args:
        gps_stream (str): Raw GPS data stream as a JSON string.

    Returns:
        Optional[Dict[str, Any]]: Parsed GPS data dictionary or None if parsing fails.
    """
    try:
        data = json.loads(gps_stream)
        # Basic validation of expected keys
        if not all(k in data for k in ("latitude", "longitude", "timestamp")):
            logger.warning("GPS stream missing required keys.")
            return None

        # Convert timestamp to datetime object if it's a string
        if isinstance(data["timestamp"], str):
            try:
                data["timestamp"] = datetime.fromisoformat(data["timestamp"]).replace(tzinfo=timezone.utc)
            except ValueError:
                logger.warning("Invalid timestamp format in GPS stream.")
                return None

        return data
    except json.JSONDecodeError:
        logger.warning("Failed to decode GPS stream JSON.")
        return None
    except Exception as e:
        logger.error(f"Unexpected error parsing GPS stream: {e}")
        return None


def estimate_arrival_time(
    route: List[Tuple[float, float]],
    average_speed_kmh: float,
    start_time: Optional[datetime] = None,
) -> Optional[datetime]:
    """
    Estimate the arrival time for a given route based on average speed.

    Args:
        route (List[Tuple[float, float]]): List of (latitude, longitude) tuples defining the route.
        average_speed_kmh (float): Average speed in kilometers per hour.
        start_time (Optional[datetime]): Start time of the trip. Defaults to current UTC time.

    Returns:
        Optional[datetime]: Estimated arrival time as a datetime object, or None if inputs are invalid.
    """
    if average_speed_kmh <= 0:
        logger.warning("Average speed must be positive to estimate arrival time.")
        return None

    if not route or len(route) < 2:
        logger.warning("Route must contain at least two points to estimate arrival time.")
        return None

    if start_time is None:
        start_time = datetime.now(timezone.utc)

    total_distance_km = calculate_route_distance(route, unit="km")
    travel_hours = total_distance_km / average_speed_kmh
    travel_seconds = travel_hours * 3600

    arrival_time = start_time + timedelta(seconds=travel_seconds)
    return arrival_time


def mask_email(email: str) -> str:
    """
    Mask an email address to protect user privacy.

    Example: john.doe@example.com -> j***@example.com

    Args:
        email (str): Email address to mask.

    Returns:
        str: Masked email address.
    """
    try:
        local_part, domain = email.split("@")
        if len(local_part) <= 1:
            masked_local = "*"
        else:
            masked_local = local_part[0] + "*" * (len(local_part) - 1)
        return f"{masked_local}@{domain}"
    except Exception:
        logger.warning(f"Invalid email format for masking: {email}")
        return email


def mask_phone_number(phone: str) -> str:
    """
    Mask a phone number to protect user privacy.

    Example: +1234567890 -> +12****7890

    Args:
        phone (str): Phone number string.

    Returns:
        str: Masked phone number.
    """
    try:
        if len(phone) < 6:
            return "*" * len(phone)
        prefix = phone[:3]
        suffix = phone[-3:]
        masked = prefix + "*" * (len(phone) - 6) + suffix
        return masked
    except Exception:
        logger.warning(f"Invalid phone number format for masking: {phone}")
        return phone


def validate_gps_coordinate(lat: float, lon: float) -> bool:
    """
    Validate if the given latitude and longitude are within valid ranges.

    Args:
        lat (float): Latitude in decimal degrees.
        lon (float): Longitude in decimal degrees.

    Returns:
        bool: True if valid, False otherwise.
    """
    if not (-90.0 <= lat <= 90.0):
        logger.debug(f"Invalid latitude: {lat}")
        return False
    if not (-180.0 <= lon <= 180.0):
        logger.debug(f"Invalid longitude: {lon}")
        return False
    return True


def filter_route_points(
    route: List[Tuple[float, float]]
) -> List[Tuple[float, float]]:
    """
    Filter out invalid GPS points from a route.

    Args:
        route (List[Tuple[float, float]]): List of (latitude, longitude) tuples.

    Returns:
        List[Tuple[float, float]]: Filtered list with only valid GPS points.
    """
    filtered = [point for point in route if validate_gps_coordinate(*point)]
    if len(filtered) < len(route):
        logger.info(f"Filtered out {len(route) - len(filtered)} invalid GPS points from route.")
    return filtered


def anonymize_user_profile(profile: Dict[str, Any]) -> Dict[str, Any]:
    """
    Anonymize user profile data to comply with privacy regulations.

    This function masks emails, phone numbers, and removes sensitive fields.

    Args:
        profile (Dict[str, Any]): User profile dictionary.

    Returns:
        Dict[str, Any]: Anonymized user profile.
    """
    anonymized = profile.copy()

    email = anonymized.get("email")
    if email:
        anonymized["email"] = mask_email(email)

    phone = anonymized.get("phone")
    if phone:
        anonymized["phone"] = mask_phone_number(phone)

    # Remove sensitive fields
    sensitive_fields = [
        "password",
        "ssn",
        "credit_card_number",
        "payment_info",
        "token",
        "refresh_token",
        "address",
        "date_of_birth",
    ]
    for field in sensitive_fields:
        anonymized.pop(field, None)

    return anonymized


def parse_iso_datetime(dt_str: str) -> Optional[datetime]:
    """
    Parse an ISO 8601 datetime string into a timezone-aware datetime object.

    Args:
        dt_str (str): ISO 8601 datetime string.

    Returns:
        Optional[datetime]: Parsed datetime object or None if parsing fails.
    """
    try:
        dt = datetime.fromisoformat(dt_str)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt
    except Exception:
        logger.warning(f"Failed to parse ISO datetime string: {dt_str}")
        return None


from datetime import timedelta  # imported here to keep imports grouped logically above