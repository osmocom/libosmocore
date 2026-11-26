/*
 * (C) 2022 by sysmocom - s.f.m.c. GmbH
 * All Rights Reserved
 *
 * Author: Pau Espin Pedrol <pespin@sysmocom.de>
 *
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 2 of the License, or
 * (at your option) any later version.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 */

#include <string.h>
#include <stdio.h>
#include <stdlib.h>

#include <osmocom/core/utils.h>
#include <osmocom/core/msgb.h>

#include <osmocom/gsm/protocol/gsm_48_049.h>
#include <osmocom/gsm/cbsp.h>

struct test_case {
	const char *name;
	const char *hex_pdu;
	bool exp_failure;
};

static const struct test_case test_case_list[] = {
	{
/*
CBSP WRITE-REPLACE FAILURE
 Message Type: WRITE-REPLACE FAILURE (3)
 Message Length: 44
 IE: Message Identifier: 0x0031
  Information Element Identifier: Message Identifier (14)
  Message Identifier: 0x0031
 IE: New Serial Number: 0x4170
  Information Element Identifier: New Serial Number (3)
  New Serial Number: 0x4170
 IE: Failure List: 2 items
  Information Element Identifier: Failure List (9)
  Information Element Length: 15
  Failure List Item: MCC 901 International Mobile, shared code, MNC 70 Clementvale Baltic OÜ, LAC 0x0018, CI 0x0030: Cause Cell-identity-not-valid
   Cell ID Discriminator: CGI (0)
   Mobile Country Code (MCC): International Mobile, shared code (901)
   Mobile Network Code (MNC): Clementvale Baltic OÜ (70)
   Location Area Code (LAC): 0x0018
   Cell Identifier (CI): 0x0030
   Cause: Cell-identity-not-valid (0x03)
  Failure List Item: LAC 02711, CI 0xc351: Cause LAI-or-LAC-not-valid
   Cell ID Discriminator: LAC+CI (1)
   Location Area Code (LAC): 0x2711
   Cell Identifier (CI): 0xc351
   Cause: LAI-or-LAC-not-valid (0x0f)
 IE: Cell List (CGI): 2 items
  Information Element Identifier: Cell List (4)
  Information Element Length: 15
  Cell ID Discriminator: CGI (0)
  Cell List Item: MCC 901 International Mobile, shared code, MNC 70 Clementvale Baltic OÜ, LAC 0x0017, CI 0x002a
   Mobile Country Code (MCC): International Mobile, shared code (901)
   Mobile Network Code (MNC): Clementvale Baltic OÜ (70)
   Location Area Code (LAC): 0x0017
   Cell Identifier (CI): 0x002a
  Cell List Item: MCC 901 International Mobile, shared code, MNC 70 Clementvale Baltic OÜ, LAC 0x0018, CI 0x002a
   Mobile Country Code (MCC): International Mobile, shared code (901)
   Mobile Network Code (MNC): Clementvale Baltic OÜ (70)
   Location Area Code (LAC): 0x0018
   Cell Identifier (CI): 0x002a
 IE: Channel Indicator: basic channel
  Information Element Identifier: Channel Indicator (18)
  Channel Indicator: basic channel (0x00)
*/
		.name = "CBSP WRITE-REPLACE FAILURE",
		.hex_pdu = "0300002c0e003103417009000f0009f1070018003003012711c3510f04000f0009f1070017002a09f1070018002a1200",
	},
	{
		/* CELL_IDENT_BSS => empty cell list */
		.name = "CBSP RESET: Cell List (BSS)",
		.hex_pdu = "1000000404000106",
	},
	{
		/* CELL_IDENT_NO_CELL is not listed in 3GPP TS 48.049, 8.2.6,
		 * but we still parse it as an empty cell list */
		.name = "CBSP RESET: Cell List (NO_CELL)",
		.hex_pdu = "1000000404000103",
	},
	{
		/* same as the previos one, but with trailing bytes (ignored) */
		.name = "CBSP RESET: Cell List (NO_CELL) with trailing bytes",
		.hex_pdu = "1000000404000303ffff",
	},
	{
		/* CELL_IDENT_LAC with short LAC => failure */
		.name = "CBSP RESET: Cell List (LAC, short)",
		.hex_pdu = "1000000404000205ff",
	},
	{
		/* XXX: CELL_IDENT_LAC with missing LAC => expected failure (passes) */
		.name = "CBSP RESET: Cell List (LAC, missing)",
		.hex_pdu = "1000000404000105",
	},
	{
		/* CELL_IDENT_LAC with malformed length => failure */
		.name = "CBSP RESET: Cell List (malformed TLV)",
		.hex_pdu = "100000040400ff05",
	},
	{
		/* unknown cell identification discriminator => failure */
		.name = "CBSP RESET: Cell List (unknown discriminator)",
		.hex_pdu = "100000040400010f",
	},
};

static struct msgb *msgb_from_hex(unsigned int size, const char *hex)
{
	struct msgb *msg = msgb_alloc(size, "test_cbsp");
	OSMO_ASSERT(msg);
	msg->l1h = msgb_put(msg, osmo_hexparse(hex, msg->data, msgb_tailroom(msg)));
	msg->l2h = msg->l1h + sizeof(struct cbsp_header);
	return msg;
}

static void test_decode(void)
{
	struct msgb *msg;
	struct osmo_cbsp_decoded *cbsp_dec;

	printf("=== %s start ===\n", __func__);

	for (unsigned int i = 0; i < ARRAY_SIZE(test_case_list); i++) {
		const struct test_case *tc = &test_case_list[i];
		const char *verdict;

		printf("TC[%u] '%s'\n", i, tc->name);
		printf("TC[%u] PDU: %s\n", i, tc->hex_pdu);

		msg = msgb_from_hex(strlen(tc->hex_pdu), tc->hex_pdu);

		cbsp_dec = osmo_cbsp_decode(NULL, msg);
		if (cbsp_dec != NULL)
			verdict = "pass";
		else /* osmo_cbsp_errstr may be unset (NULL) */
			verdict = osmo_cbsp_errstr ? : "error";
		printf("TC[%u] osmo_cbsp_decode() result: %s\n", i, verdict);

		talloc_free(cbsp_dec);
		msgb_free(msg);
	}

	printf("=== %s end ===\n", __func__);
}

int main(int argc, char **argv)
{
	test_decode();

	return EXIT_SUCCESS;
}
