#include <unistd.h>
#include <usdt.h>

int main(void)
{
	for (;;) {
		USDT(test, ints, 3U, -3);
		usleep(100 * 1000);
	}
}
