int main(void)
{
    for (;;)
        __asm__ __volatile__("" ::: "memory");
}
