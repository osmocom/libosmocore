/*
 * This program is a test for osmo_gsm48_decode_bcap() and
 * osmo_gsm48_encode_bcap() functions.  It reads a set of hex strings
 * from a file, with each line representing the value of bearer capability
 * information element as emitted by a GSM MS, i.e., following GSM 04.08
 * BC-IE rules for MS->network direction.  Each MS-emitted BC-IE is decoded
 * as an MSC would do it, and the result of that decoding is printed.
 * We then re-encode the result following MS->network encoding rules,
 * and check if we got the original byte string back.  Most of the time
 * we expect a match, but sometimes we may follow spec rules more
 * strictly than some MS, in which case our re-encoding will produce
 * a different result than what is observed in the field from real MS.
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

static void print_decoded_bc_speech(const struct osmo_bearer_cap *bc)
{
	const struct osmo_bcap_speech *bcs = &bc->speech;
	unsigned n;

	printf("Speech version list:");
	for (n = 0; n < bcs->num_vers; n++)
		printf(" %u", bcs->vers[n]);
	putchar('\n');
	if (bcs->ctm)
		printf("CTM text telephony\n");
}

static void print_decoded_bc_data(const struct osmo_bearer_cap *bc)
{
	const struct osmo_bcap_data *bcd = &bc->data;

	/* Abbreviated names for parameters are from 3GPP TS 27.001 Table B.5 */
	printf("Octet 4: DC=%u S=%u DM=%u C=%u NIRR=%u E=%u\n", bcd->compress,
		bcd->structure, bcd->duplex, bcd->config, bcd->nirr,
		bcd->establish);
	printf("Octet 5: RA=%u", bcd->rate_adaption);
	if (bcd->rate_adaption == GSM48_BCAP_RA_OTHER)
		printf(" Other_RA=%u", bcd->other_ra);
	printf(" SAP=%u\n", bcd->sig_access);
	if (bcd->rate_adaption == GSM48_BCAP_RA_OTHER &&
	    bcd->other_ra == GSM48_BCAP_OTHER_RA_V120)
		printf("V.120 parameters: 0x%02X\n", bcd->v120_params);
	printf("Octet 6: UIL1P=%u SA=%u\n", bcd->uil1p, bcd->async);
	printf("Octet 6a: NSB=%u N=%u NDB=%u UR=%u\n", bcd->stop_bits_ind,
		bcd->v110_negot, bcd->data_bits_ind, bcd->user_rate);
	printf("Octet 6b: IR=%u NICT=%u NICR=%u NPB=%u\n", bcd->interm_rate,
		bcd->nic_tx, bcd->nic_rx, bcd->parity);
	printf("Octet 6c: CE=%u MT=%u", bcd->transp, bcd->modem_type);
	if (bcd->other_modem_type)
		printf(" OMT=%u", bcd->other_modem_type);
	putchar('\n');
	/* Octets 6d through 6g were added in later GSM and 3GPP releases.
	 * Aside from OMT field which is a kind of overflow of MT in octet 6c,
	 * all further additions become meaningful only when FNUR is given.
	 * MS that don't set FNUR don't send any further octets beyond 6d,
	 * even ignoring language in the spec that 6e is required when 6d
	 * is included.
	 */
	if (bcd->fnur) {
		printf("FNUR=%u", bcd->fnur);
		if (bcd->accept_tchf48)
			printf(" TCH/F4.8");
		if (bcd->accept_tchf96)
			printf(" TCH/F9.6");
		if (bcd->accept_tchf144)
			printf(" TCH/F14.4");
		if (bcd->accept_tchf288)
			printf(" TCH/F28.8");
		if (bcd->accept_tchf320)
			printf(" TCH/F32.0");
		if (bcd->accept_tchf432)
			printf(" TCH/F43.2");
		if (bcd->max_tch_minus1)
			printf(" Max_TCH=%u", bcd->max_tch_minus1 + 1);
		if (bcd->uimi)
			printf(" UIMI=%u", bcd->uimi);
		if (bcd->waiur)
			printf(" WAIUR=%u", bcd->waiur);
		if (bcd->asymmetry)
			printf(" Asym_pref=%u", bcd->asymmetry);
		putchar('\n');
	}
	if (bcd->have_uil2p)
		printf("UIL2P=%u\n", bcd->uil2p);
}

static void print_decoded_bc(const struct osmo_bearer_cap *bc)
{
	const char *str;

	switch (bc->itc) {
	case GSM48_BCAP_ITCAP_SPEECH:
		str = "speech";
		break;
	case GSM48_BCAP_ITCAP_UNR_DIG_INF:
		str = "UDI";
		break;
	case GSM48_BCAP_ITCAP_3k1_AUDIO:
		str = "modem emulation";
		break;
	case GSM48_BCAP_ITCAP_FAX_G3:
		str = "fax";
		break;
	case GSM48_BCAP_ITCAP_OTHER:
		str = "other";
		break;
	default:
		str = "unknown";
	}
	printf("Information transfer capability: %u (%s)\n", bc->itc, str);
	if (bc->itc == GSM48_BCAP_ITCAP_OTHER)
		printf("Other ITC: %u\n", bc->data.other_itc);

	switch (bc->rrq) {
	case GSM48_BCAP_RRQ_FR_ONLY:
		str = "FR only";
		break;
	case GSM48_BCAP_RRQ_DUAL_HR:
		str = "HR preferred";
		break;
	case GSM48_BCAP_RRQ_DUAL_FR:
		str = "FR preferred";
		break;
	default:
		str = "unknown";
	}
	printf("Radio channel req%s: %u (%s)\n",
		(bc->itc == GSM48_BCAP_ITCAP_SPEECH) ? " for v1 speech" : "",
		bc->rrq, str);
	printf("Coding_std=%u Transfer_mode=%u\n", bc->coding, bc->tmod);

	switch (bc->itc) {
	case GSM48_BCAP_ITCAP_SPEECH:
		print_decoded_bc_speech(bc);
		break;
	case GSM48_BCAP_ITCAP_UNR_DIG_INF:
	case GSM48_BCAP_ITCAP_3k1_AUDIO:
	case GSM48_BCAP_ITCAP_FAX_G3:
	case GSM48_BCAP_ITCAP_OTHER:
		print_decoded_bc_data(bc);
		break;
	}
}

static void process_bcap(const uint8_t *bc_bytes, unsigned bc_len)
{
	struct osmo_bearer_cap bc_dec, bc_enc;
	struct msgb *msg;
	int rc;

	printf("Testing BC-IE from MS: %s\n", osmo_hexdump(bc_bytes, bc_len));
	rc = osmo_gsm48_decode_bcap(&bc_dec, bc_bytes, bc_len, false);
	if (rc < 0) {
		printf("osmo_gsm48_decode_bcap() failed!\n");
		return;
	}
	print_decoded_bc(&bc_dec);

	/* now try re-encoding */
	memcpy(&bc_enc, &bc_dec, sizeof(struct osmo_bearer_cap));
	rc = osmo_gsm48_bcap_apply_ms_rules(&bc_enc);
	if (rc < 0) {
		printf("Given BC-IE violates rules for MS->network direction\n");
		return;
	}
	msg = msgb_alloc(256, "BC-IE encoding test");
	if (!msg) {
		fprintf(stderr, "msgb_alloc() failed\n");
		exit(1);
	}
	rc = osmo_gsm48_encode_bcap(msg, true, &bc_enc, true);
	if (rc < 0) {
		printf("osmo_gsm48_encode_bcap() failed!\n");
		msgb_free(msg);
		return;
	}
	/* strip the length byte */
	msgb_pull(msg, 1);
	if (msg->len != bc_len || memcmp(msg->data, bc_bytes, bc_len) != 0) {
		printf("Re-encoding per MS rules produces different result: %s\n",
			msgb_hexdump(msg));
	}
	msgb_free(msg);
}

static void process_line(char *linebuf, const char *filename, int lineno)
{
	uint8_t bc_bytes[14];	/* maximum valid BC-IE value part */
	char *cp;
	int rc;

	/* Strip comments, if any: they will confuse osmo_hexparse(). */
	cp = strchr(linebuf, '#');
	if (cp)
		*cp = '\0';
	rc = osmo_hexparse(linebuf, bc_bytes, sizeof(bc_bytes));
	if (rc < 0) {
		fprintf(stderr, "%s line %d: invalid hex string input\n",
			filename, lineno);
		exit(1);
	}
	/* Empty result is not an error: we have blank and comment-only lines,
	 * which we simply skip. */
	if (rc == 0)
		return;
	process_bcap(bc_bytes, rc);
	putchar('\n');
}

int main(int argc, char **argv)
{
	const char *filename;
	FILE *inf;
	int lineno;
	char linebuf[256];

	if (argc != 2) {
		fprintf(stderr, "usage: %s hex-input-file\n", argv[0]);
		exit(1);
	}
	filename = argv[1];
	inf = fopen(filename, "r");
	if (!inf) {
		perror(filename);
		exit(1);
	}
	for (lineno = 1; fgets(linebuf, sizeof(linebuf), inf); lineno++)
		process_line(linebuf, filename, lineno);
	exit(0);
}
