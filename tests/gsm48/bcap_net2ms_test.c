/*
 * This program is a test for osmo_gsm48_encode_bcap() and
 * osmo_gsm48_decode_bcap() functions, operating in the network->MS direction.
 * Unlike the MS->network test that reads field-captured BC-IE specimen
 * from a file, this test contains hard-coded BC-IE structures representing
 * what an MSC might send to an MS, e.g., in the SETUP message of a new MT
 * call, after transforming a received ISDN BC-IE into GSM BC-IE per the rules
 * of GSM 09.07.  We encode each BC-IE to be tested, print the encoded byte
 * string to be sent to the MS, and then test the decoding step to be done
 * by the MS.  The decoded structure at the MS needs to match the original
 * structure encoded at the MSC.
 *
 * Author: Mychaela N. Falconia <falcon@freecalypso.org>, 2026 - however,
 * Mother Mychaela's contributions are NOT subject to copyright.
 * No rights reserved, all rights relinquished.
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
 */

#include <stdio.h>
#include <stdint.h>
#include <stdbool.h>
#include <stdlib.h>
#include <string.h>
#include <osmocom/core/msgb.h>
#include <osmocom/core/utils.h>
#include <osmocom/gsm/protocol/gsm_04_08.h>
#include <osmocom/gsm/gsm48_ie.h>

static void test_one_case(const struct osmo_bearer_cap *bc_msc)
{
	struct msgb *msg;
	uint8_t encoded_len;
	struct osmo_bearer_cap bc_ms;
	int rc;

	msg = msgb_alloc(256, "BC-IE encoding test");
	if (!msg) {
		fprintf(stderr, "msgb_alloc() failed\n");
		exit(1);
	}
	rc = osmo_gsm48_encode_bcap(msg, true, bc_msc, false);
	if (rc < 0) {
		printf("osmo_gsm48_encode_bcap() failed!\n\n");
		msgb_free(msg);
		return;
	}
	encoded_len = msgb_pull_u8(msg);
	if (encoded_len != msg->len) {
		printf("osmo_gsm48_encode_bcap() encoded wrong length: "
			"%u in L field, %u actual bytes of V\n\n",
			encoded_len, msg->len);
		msgb_free(msg);
		return;
	}
	printf("BC-IE encoded value: %s\n", msgb_hexdump(msg));
	/* now decode it back and verify */
	rc = osmo_gsm48_decode_bcap(&bc_ms, msg->data, msg->len, true);
	msgb_free(msg);
	if (rc < 0) {
		printf("osmo_gsm48_decode_bcap() failed!\n\n");
		return;
	}
	if (memcmp(bc_msc, &bc_ms, sizeof(struct osmo_bearer_cap)) != 0) {
		printf("struct osmo_bearer_cap decoded by the MS "
			"fails to match the one encoded by the MSC!\n");
		printf("MSC: %s\n", osmo_hexdump((const uint8_t *) bc_msc,
					sizeof(struct osmo_bearer_cap)));
		printf("MS : %s\n", osmo_hexdump((const uint8_t *) &bc_ms,
					sizeof(struct osmo_bearer_cap)));
		putchar('\n');
		return;
	}
	printf("Test case passed\n\n");
}

int main(int argc, char **argv)
{
	struct osmo_bearer_cap bc;

	printf("Incoming speech call\n");
	osmo_gsm48_bcap_init(&bc, GSM48_BCAP_ITCAP_SPEECH);
	test_one_case(&bc);

	printf("Incoming fax call\n");
	osmo_gsm48_bcap_init(&bc, GSM48_BCAP_ITCAP_FAX_G3);
	test_one_case(&bc);

	printf("ISDN V.110 call at 9.6 kbit/s, network prefers T\n");
	osmo_gsm48_bcap_init(&bc, GSM48_BCAP_ITCAP_UNR_DIG_INF);
	bc.data.user_rate = GSM48_BCAP_UR_9600;
	bc.data.transp = GSM48_BCAP_TR_TR_PREF;
	bc.data.structure = GSM48_BCAP_STRUCT_UNSTRUCT;
	test_one_case(&bc);

	printf("ISDN V.110 call at 9.6 kbit/s, network prefers NT\n");
	osmo_gsm48_bcap_init(&bc, GSM48_BCAP_ITCAP_UNR_DIG_INF);
	bc.data.user_rate = GSM48_BCAP_UR_9600;
	bc.data.transp = GSM48_BCAP_TR_RLP_PREF;
	bc.data.structure = GSM48_BCAP_STRUCT_SDU_INTEG;
	test_one_case(&bc);

	printf("ISDN V.110 call at 14.4 kbit/s, network prefers T\n");
	osmo_gsm48_bcap_init(&bc, GSM48_BCAP_ITCAP_UNR_DIG_INF);
	bc.data.fnur = GSM48_BCAP_FNUR_X1_V110_14400;
	bc.data.transp = GSM48_BCAP_TR_TR_PREF;
	bc.data.structure = GSM48_BCAP_STRUCT_UNSTRUCT;
	test_one_case(&bc);

	printf("ISDN V.110 call at 14.4 kbit/s, network prefers NT\n");
	osmo_gsm48_bcap_init(&bc, GSM48_BCAP_ITCAP_UNR_DIG_INF);
	bc.data.fnur = GSM48_BCAP_FNUR_X1_V110_14400;
	bc.data.transp = GSM48_BCAP_TR_RLP_PREF;
	bc.data.structure = GSM48_BCAP_STRUCT_SDU_INTEG;
	test_one_case(&bc);

	exit(0);
}
