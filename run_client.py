import os
from dotenv import load_dotenv

from src.network import start_client


def main():
    load_dotenv()
    host = os.getenv("SECURECHAT_HOST", "127.0.0.1")
    port = int(os.getenv("SECURECHAT_PORT", "5000"))
    
    # Parse connection timeout
    timeout = int(os.getenv("CONNECTION_TIMEOUT", "0"))
    
    start_client(host, port, timeout=timeout)


if __name__ == "__main__":
    main()
