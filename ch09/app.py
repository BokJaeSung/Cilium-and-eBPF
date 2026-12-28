# 파일에 저장하는 앱. 디스크가 꽉 차면 관리자에게 알린다 (error path)
import socket, sys

try:
    with open(sys.argv[1], "wb") as f:
        f.write(b"x" * 65536)
    print("저장 성공")
except OSError as e:
    print("저장 실패:", e.strerror)
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.sendto(b"disk full", ("127.0.0.1", 9999))
        print("알림 전송")
    except OSError as e:
        print("알림도 실패:", e.strerror)
