import os
from dotenv import load_dotenv

from src.network import start_server


def main():
    load_dotenv()
    host = os.getenv("SECURECHAT_HOST", "127.0.0.1")
    port = int(os.getenv("SECURECHAT_PORT", "5000"))
    start_server(host, port)


if __name__ == "__main__":
    main()
