const char banner[] = "Acme mcu boot 2.4.1 build 77";
__attribute__((section(".cal"), used)) const char caltab[] = "ACME-CAL-TABLE-0001";
int counter = 0x1234abcd;
int bss_var;
void reset(void) { volatile const char *p = banner; while (1) { counter += p[0]; bss_var++; } }
