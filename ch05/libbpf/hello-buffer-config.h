// 커널 쪽과 사용자 쪽이 같이 쓰는 이벤트 모양
struct data_t {
   int pid;
   int uid;
   char command[16];
   char message[12];
   char path[16];
};
