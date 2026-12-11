#include <linux/futex.h>
#include <sys/syscall.h>
#include <unistd.h>
#include <usdt.h>

int main(void)
{
	int futex_word = 0;

	for (;;) {
		USDT(test, ints, 3U, -3);
		syscall(SYS_futex, &futex_word, FUTEX_WAKE_PRIVATE, 1);
		usleep(10 * 1000);
	}
}
