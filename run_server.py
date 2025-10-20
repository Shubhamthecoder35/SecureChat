import os
from dotenv import load_dotenv

from src.network import start_server


def main():
    load_dotenv()
    host = os.getenv("SECURECHAT_HOST", "127.0.0.1")
    port = int(os.getenv("SECURECHAT_PORT", "5000"))
    
    # Parse allowed IPs from environment
    allowed_ips_str = os.getenv("ALLOWED_IPS", "")
    allowed_ips = [ip.strip() for ip in allowed_ips_str.split(",") if ip.strip()] if allowed_ips_str else None
    
    # Parse connection timeout
    timeout = int(os.getenv("CONNECTION_TIMEOUT", "0"))
    
    start_server(host, port, allowed_ips=allowed_ips, timeout=timeout)


if __name__ == "__main__":
    main()
