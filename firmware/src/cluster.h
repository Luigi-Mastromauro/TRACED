#ifndef __CLUSTER_H
#define __CLUSTER_H

// Setting Register read and write functions
#define write_setting_reg(RegOffset, Data) \
  	Xil_Out32((XPAR_SETTINGS_REGISTERS_0_S00_AXI_BASEADDR) + (RegOffset<<2), (u32)(Data))

#define read_setting_reg(RegOffset) \
    Xil_In32((XPAR_SETTINGS_REGISTERS_0_S00_AXI_BASEADDR) + (RegOffset<<2))

// Setting register names
#define PS_LED   0
#define SWITCHES 8
#define PKT_SIZE 9
#define PL_LED   10

/* Max number of boards supported */
#define MAX_BOARDS 255

#endif
