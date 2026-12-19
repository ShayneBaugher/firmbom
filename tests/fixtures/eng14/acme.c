int acme_counter = 41;
const char acme_banner[] = "Acme widget runtime 3.1";
int acme_add(int a, int b) { return a + b + acme_counter; }
int main(void) { return acme_add(1, 2); }
