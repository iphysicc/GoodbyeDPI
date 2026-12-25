#define HOST_MAXLEN 253
/* Largest packet WinDivert can return (WINDIVERT_MTU_MAX). A smaller buffer makes
 * WinDivertRecv fail on large send offload packets. */
#define MAX_PACKET_SIZE (40 + 0xFFFF)

#ifndef DEBUG
#define debug(...) do {} while (0)
#else
#define debug(...) printf(__VA_ARGS__)
#endif

int main(int argc, char *argv[]);
void deinit_all();
/* The service is being stopped: closing the filters is not an error. */
void set_exiting(void);
