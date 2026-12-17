#ifndef __ONEWIRE_GPIO_H__
#define __ONEWIRE_GPIO_H__

#include <linux/types.h>

bool onewire_bus_lock(void);
void onewire_bus_unlock(void);
void Delay_us(unsigned int T);
void Delay_ns(unsigned int T);
unsigned char ow_reset(void);
unsigned char read_byte(void);
void write_byte(char val);

#endif
