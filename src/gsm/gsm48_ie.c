/*! \file gsm48_ie.c
 * GSM Mobile Radio Interface Layer 3 messages.
 * 3GPP TS 04.08 version 7.21.0 Release 1998 / ETSI TS 100 940 V7.21.0. */
/*
 * (C) 2008 by Harald Welte <laforge@gnumonks.org>
 * (C) 2009-2010 by Andreas Eversberg
 *
 * All Rights Reserved
 *
 * SPDX-License-Identifier: GPL-2.0+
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


#include <stdint.h>
#include <string.h>
#include <errno.h>

#include <osmocom/core/utils.h>
#include <osmocom/core/msgb.h>
#include <osmocom/gsm/tlv.h>
#include <osmocom/gsm/mncc.h>
#include <osmocom/core/bitvec.h>
#include <osmocom/gsm/protocol/gsm_04_08.h>
#include <osmocom/gsm/gsm48_ie.h>

/*! \addtogroup gsm0408
 *  @{
 */

static const char bcd_num_digits[] = {
	'0', '1', '2', '3', '4', '5', '6', '7',
	'8', '9', '*', '#', 'a', 'b', 'c', '\0'
};

/*! Like gsm48_decode_bcd_number2() but with less airtight bounds checking.
 *  \param[out] output Caller-provided output buffer
 *  \param[in] output_len sizeof(output)
 *  \param[in] bcd_lv Length-Value portion of to-be-decoded IE
 *  \param[in] h_len Length of an optional heder between L and V portion
 *  \returns 0 in case of success; negative on error */
int gsm48_decode_bcd_number(char *output, int output_len,
			    const uint8_t *bcd_lv, int h_len)
{
	uint8_t in_len = bcd_lv[0];
	/* Just assume the input buffer is big enough for the length byte and the following data, so pass in_len + 1 for
	 * the input buffer size. */
	return gsm48_decode_bcd_number2(output, output_len, bcd_lv, in_len + 1, h_len);
}

/*! Decode a 'called/calling/connect party BCD number' as in 10.5.4.7.
 * \param[out] output  Caller-provided output buffer.
 * \param[in] output_len  sizeof(output).
 * \param[in] bcd_lv  Length-Value part of to-be-decoded IE.
 * \param[in] input_len  Size of the bcd_lv buffer for bounds checking.
 * \param[in] h_len  Length of an optional header between L and V parts.
 * \return 0 in case of success, negative on error.
 *
 * Errors checked:
 *   - no or too little input data (-EIO),
 *   - IE length exceeds input data size (-EINVAL),
 *   - no or too little output buffer size (-ENOSPC),
 *   - decoded number exceeds size of the output buffer (-ENOSPC).
 *
 * The output is guaranteed to be nul terminated iff output_len > 0.
 */
int gsm48_decode_bcd_number2(char *output, size_t output_len,
			     const uint8_t *bcd_lv, size_t input_len,
			     size_t h_len)
{
	uint8_t in_len;
	int i;
	bool truncated = false;
	if (output_len < 1)
		return -ENOSPC;
	*output = '\0';
	if (input_len < 1)
		return -EIO;
	in_len = bcd_lv[0];
	/* len + 1: the BCD length plus the length byte itself must fit in the input buffer. */
	if (input_len < in_len + 1)
		return -EINVAL;

	for (i = 1 + h_len; i <= in_len; i++) {
		/* lower nibble */
		if (output_len <= 1) {
			truncated = true;
			break;
		}
		*output++ = bcd_num_digits[bcd_lv[i] & 0xf];
		output_len--;

		/* higher nibble */
		if (output_len <= 1) {
			/* not truncated if there is exactly one 0xf ('\0') higher nibble remaining */
			if (i == in_len && (bcd_lv[i] & 0xf0) == 0xf0) {
				break;
			}

			truncated = true;
			break;
		}
		*output++ = bcd_num_digits[bcd_lv[i] >> 4];
		output_len--;
	}
	if (output_len >= 1)
		*output++ = '\0';

	/* Indicate whether the output was truncated */
	if (truncated)
		return -ENOSPC;

	return 0;
}

/*! convert a single ASCII character to call-control BCD */
static int asc_to_bcd(const char asc)
{
	int i;

	for (i = 0; i < ARRAY_SIZE(bcd_num_digits); i++) {
		if (bcd_num_digits[i] == asc)
			return i;
	}
	return -EINVAL;
}

/*! convert a ASCII phone number to 'called/calling/connect party BCD number'
 *  \param[out] bcd_lv Caller-provided output buffer
 *  \param[in] max_len Maximum Length of \a bcd_lv
 *  \param[in] h_len Length of an optional heder between L and V portion
 *  \param[in] input phone number as 0-terminated ASCII
 *  \returns number of bytes used in \a bcd_lv; negative on error
 *
 * Depending on a context (e.g. called or calling party BCD number), the
 * optional header between L and V parts can contain TON (Type Of Number),
 * NPI (Numbering Plan Indication), presentation or screening indicator.
 * NOTE: it is up to the caller to initialize this header!
 */
int gsm48_encode_bcd_number(uint8_t *bcd_lv, uint8_t max_len,
		      int h_len, const char *input)
{
	int in_len = strlen(input);
	int len;
	int i;
	uint8_t *bcd_cur = bcd_lv + 1 + h_len;

	/* two digits per byte, plus type byte */
	len = in_len/2 + h_len;
	if (in_len % 2)
		len++;

	/* the L octet plus len octets must fit into bcd_lv */
	if (1 + len > max_len)
		return -EIO;
	/* Lengths spanning multiple bytes cannot be encoded */
	if (len > 0xff)
		return -EIO;
	bcd_lv[0] = len;

	for (i = 0; i < in_len; i++) {
		int rc = asc_to_bcd(input[i]);
		if (rc < 0)
			return rc;
		if (i % 2 == 0)
			*bcd_cur = rc;
		else
			*bcd_cur++ |= (rc << 4);
	}
	/* append padding nibble in case of odd length */
	if (i % 2)
		*bcd_cur++ |= 0xf0;

	/* return how many bytes we used */
	return (bcd_cur - bcd_lv);
}

/*! Decode TS 04.08 Bearer Capability IE (10.5.4.5), legacy version.
 *  \param[out] bcap Caller-provided memory for decoded output
 *  \param[in] lv LV portion of TS 04.08 Bearer Capability
 *  \returns 0 on success; negative on error */
int gsm48_decode_bearer_cap(struct gsm_mncc_bearer_cap *bcap,
			     const uint8_t *lv)
{
	uint8_t in_len = lv[0];
	int i, s;

	if (in_len < 1)
		return -EINVAL;

	bcap->speech_ver[0] = -1; /* end of list, of maximum 7 values */

	/* octet 3 */
	bcap->transfer = lv[1] & 0x07;
	bcap->mode = (lv[1] & 0x08) >> 3;
	bcap->coding = (lv[1] & 0x10) >> 4;
	bcap->radio = (lv[1] & 0x60) >> 5;

	switch (bcap->transfer) {
	case GSM_MNCC_BCAP_SPEECH:
		i = 1;
		s = 0;
		if ((lv[1] & 0x80) != 0) { /* octet 3a is absent */
			switch (bcap->radio) {
			case GSM48_BCAP_RRQ_FR_ONLY:
				bcap->speech_ver[s++] = GSM48_BCAP_SV_FR;
				break;
			case GSM48_BCAP_RRQ_DUAL_HR:
				bcap->speech_ver[s++] = GSM48_BCAP_SV_HR;
				bcap->speech_ver[s++] = GSM48_BCAP_SV_FR;
				break;
			case GSM48_BCAP_RRQ_DUAL_FR:
				bcap->speech_ver[s++] = GSM48_BCAP_SV_FR;
				bcap->speech_ver[s++] = GSM48_BCAP_SV_HR;
				break;
			}
			bcap->speech_ver[s] = -1; /* end of list */
			return 0;
		}
		while (!(lv[i] & 0x80)) {
			i++; /* octet 3a etc */
			if (in_len < i)
				return 0;
			bcap->speech_ver[s++] = lv[i] & 0x0f;
			bcap->speech_ver[s] = -1; /* end of list */
			if (i == 2) /* octet 3a */
				bcap->speech_ctm = (lv[i] & 0x20) >> 5;
			if (s == 7) /* maximum speech versions + end of list */
				return 0;
		}
		break;
	case GSM_MNCC_BCAP_UNR_DIG:
	case GSM_MNCC_BCAP_AUDIO:
	case GSM_MNCC_BCAP_FAX_G3:
		i = 1;
		while (!(lv[i] & 0x80)) {
			i++; /* octet 3a etc */
			if (in_len < i)
				return 0;
			/* ignore them */
		}
		/* octet 4: skip */
		i++;
		/* octet 5 */
		i++;
		if (in_len < i)
			return 0;
		bcap->data.rate_adaption = (lv[i] >> 3) & 3;
		bcap->data.sig_access = lv[i] & 7;
		while (!(lv[i] & 0x80)) {
			i++; /* octet 5a etc */
			if (in_len < i)
				return 0;
			/* ignore them */
		}
		/* octet 6 */
		i++;
		if (in_len < i)
			return 0;
		bcap->data.async = lv[i] & 1;
		if (!(lv[i] & 0x80)) {
			i++;
			if (in_len < i)
				return 0;
			/* octet 6a */
			bcap->data.nr_stop_bits = ((lv[i] >> 7) & 1) + 1;
			if (lv[i] & 0x10)
				bcap->data.nr_data_bits = 8;
			else
				bcap->data.nr_data_bits = 7;
			bcap->data.user_rate = lv[i]  & 0xf;

			if (!(lv[i] & 0x80)) {
				i++;
				if (in_len < i)
					return 0;
				/* octet 6b */
				bcap->data.parity = lv[i] & 7;
				bcap->data.interm_rate = (lv[i] >> 5) & 3;

				/* octet 6c */
				if (!(lv[i] & 0x80)) {
					i++;
					if (in_len < i)
						return 0;
					bcap->data.transp = (lv[i] >> 5) & 3;
					bcap->data.modem_type = lv[i] & 0x1F;
				}
			}

		}
		break;
	default:
		i = 1;
		while (!(lv[i] & 0x80)) {
			i++; /* octet 3a etc */
			if (in_len < i)
				return 0;
			/* ignore them */
		}
		/* FIXME: implement OCTET 4+ parsing */
		break;
	}

	return 0;
}

/*! Encode TS 04.08 Bearer Capability IE (10.5.4.5), legacy version.
 *  \param[out] msg Message Buffer to which IE is to be appended
 *  \param[in] lv_only Write only LV portion (1) or TLV (0)
 *  \param[in] bcap Decoded Bearer Capability to be encoded
 *  \returns 0 on success; negative on error */
int gsm48_encode_bearer_cap(struct msgb *msg, int lv_only,
			     const struct gsm_mncc_bearer_cap *bcap)
{
	uint8_t lv[32 + 1];
	int i = 1, s;

	lv[1] = bcap->transfer;
	lv[1] |= bcap->mode << 3;
	lv[1] |= bcap->coding << 4;
	lv[1] |= bcap->radio << 5;

	switch (bcap->transfer) {
	case GSM_MNCC_BCAP_SPEECH:
		for (s = 0; bcap->speech_ver[s] >= 0; s++) {
			i++; /* octet 3a etc */
			lv[i] = bcap->speech_ver[s];
			if (i == 2) /* octet 3a */
				lv[i] |= bcap->speech_ctm << 5;
		}
		lv[i] |= 0x80; /* last IE of octet 3 etc */
		break;
	case GSM48_BCAP_ITCAP_UNR_DIG_INF:
	case GSM48_BCAP_ITCAP_3k1_AUDIO:
	case GSM48_BCAP_ITCAP_FAX_G3:
		lv[i++] |= 0x80; /* last IE of octet 3 etc */
		/* octet 4
		 * 1... .... = Extension: No Extension
		 * .0.. .... = Compression: Not Allowed
		 * ..xx .... = Structure: (see below)
		 * .... 1... = Duplex mode: Full
		 * .... .0.. = Configuration: Point-to-point
		 * .... ..0. = NIRR: No meaning is associated with this value
		 * .... ...0 = Establishment: Demand
		 *
		 * For connection element "non transparent":
		 * ..00 .... = Structure: Service data unit integrity (0)
		 * For connection element "transparent":
		 * ..11 .... = Structure: Unstructured (3) */
		if ((bcap->data.transp & 0x01) == 0)
			lv[i++] = 0x88 | (0x03 << 4);
		else
			lv[i++] = 0x88;
		/* octet 5 */
		lv[i++] = 0x80 | ((bcap->data.rate_adaption & 3) << 3)
			  | (bcap->data.sig_access & 7);
		/* octet 6 */
		lv[i++] = 0x20 | (bcap->data.async & 1);
		/* octet 6a */
		lv[i++] = (bcap->data.user_rate & 0xf) |
			  (bcap->data.nr_data_bits == 8 ? 0x10 : 0x00) |
			  (bcap->data.nr_stop_bits == 2 ? 0x40 : 0x00);
		/* octet 6b */
		lv[i++] = (bcap->data.parity & 7) |
			  ((bcap->data.interm_rate & 3) << 5);
		/* octet 6c */
		lv[i] = 0x80 |
			((bcap->data.transp & 3) << 5) |
			(bcap->data.modem_type & 0x1f);
		break;
	default:
		return -EINVAL;
	}

	lv[0] = i;
	if (lv_only)
		msgb_lv_put(msg, lv[0], lv+1);
	else
		msgb_tlv_put(msg, GSM48_IE_BEARER_CAP, lv[0], lv+1);

	return 0;
}

/* Low-level decoding of BC-IE data portion */

#define	OSMO_BCAP_OCT5_MAX_EXT	2
#define	OSMO_BCAP_OCT6_MAX_EXT	7

struct osmo_bcap_data_ll {
	uint8_t octet_4;
	uint8_t octet_5;
	uint8_t octet_5_ext[OSMO_BCAP_OCT5_MAX_EXT];
	uint8_t octet_6;
	uint8_t octet_6_ext[OSMO_BCAP_OCT6_MAX_EXT];
	uint8_t octet_7;
	uint8_t extent_of_5;
	uint8_t extent_of_6;
	bool have_octet_7;
};

/* Low-level decoding of the complete BC-IE */

struct osmo_bcap_ll {
	uint8_t itc;
	ubit_t tmod;
	ubit_t coding;
	uint8_t rrq;
	union {
		struct osmo_bcap_speech speech;
		struct osmo_bcap_data_ll data;
	};
};

/*! Low-level decode bearer capability IE of 3GPP TS 24.008 section 10.5.4.5.
 *  \param[out] lld Caller-provided memory for decoded output.
 *  \param[in] ie_val Value part of the received BC-IE.
 *  \param[in] ie_len Length of the received BC-IE value part.
 *  \returns 0 on success; negative on error.
 */
static int decode_bcap_ll(struct osmo_bcap_ll *lld, const uint8_t *ie_val,
			  uint8_t ie_len)
{
	const uint8_t *cp = ie_val;
	const uint8_t *endp = ie_val + ie_len;

	memset(lld, 0, sizeof(struct osmo_bcap_ll));
	if (cp >= endp)		/* octet 3 is always mandatory */
		return -EINVAL;
	lld->rrq = (*cp & 0x60) >> 5;
	lld->coding = (*cp & 0x10) >> 4;
	lld->tmod = (*cp & 0x08) >> 3;
	lld->itc = *cp & 0x07;
	switch (lld->itc) {
	case GSM48_BCAP_ITCAP_SPEECH:
		while (!(*cp & 0x80)) {
			cp++;
			if (cp >= endp)
				return -EINVAL;
			if (*cp & 0x40)	/* not a speech version octet */
				continue;
			if ((cp == ie_val + 1) && (*cp & 0x20))
				lld->speech.ctm = true;
			if (lld->speech.num_vers >= OSMO_BCAP_MAX_SPEECH_VER)
				break;
			lld->speech.vers[lld->speech.num_vers++] = *cp & 0x0F;
		}
		break;
	case GSM48_BCAP_ITCAP_UNR_DIG_INF:
	case GSM48_BCAP_ITCAP_3k1_AUDIO:
	case GSM48_BCAP_ITCAP_FAX_G3:
	case GSM48_BCAP_ITCAP_OTHER:
		/* There are no octets 3a etc for data, but the spec tells us
		 * to ignore them if received. */
		while (!(*cp & 0x80)) {
			cp++;
			if (cp >= endp)
				return -EINVAL;
		}
		cp++;
		if (cp >= endp)		/* octet 4 is mandatory for data */
			return -EINVAL;
		if (!(*cp & 0x80))	/* ... and does not allow extension */
			return -EINVAL;
		lld->data.octet_4 = *cp++;
		if (cp >= endp)		/* octet 5 is mandatory too */
			return -EINVAL;
		if ((*cp & 0x60) != 0x00) /* verify that it really is octet 5 */
			return -EINVAL;
		lld->data.octet_5 = *cp;
		while (!(*cp & 0x80)) {
			cp++;
			if (cp >= endp)
				return -EINVAL;
			if (lld->data.extent_of_5 >= OSMO_BCAP_OCT5_MAX_EXT)
				return -EINVAL;
			lld->data.octet_5_ext[lld->data.extent_of_5++] = *cp;
		}
		cp++;
		if (cp >= endp)		/* octet 6 is mandatory */
			return -EINVAL;
		if ((*cp & 0x60) != 0x20) /* verify that it really is octet 6 */
			return -EINVAL;
		lld->data.octet_6 = *cp;
		while (!(*cp & 0x80)) {
			cp++;
			if (cp >= endp)
				return -EINVAL;
			if (lld->data.extent_of_6 >= OSMO_BCAP_OCT6_MAX_EXT)
				return -EINVAL;
			lld->data.octet_6_ext[lld->data.extent_of_6++] = *cp;
		}
		cp++;
		if (cp >= endp)		/* octet 7 is optional */
			break;
		if ((*cp & 0x60) != 0x40) /* verify that it really is octet 7 */
			return -EINVAL;
		if (!(*cp & 0x80))	/* it does not allow extension */
			return -EINVAL;
		lld->data.have_octet_7 = true;
		lld->data.octet_7 = *cp;
		break;
	default:
		return -EOPNOTSUPP;
	}
	return 0;
}

/*! Low-level encode bearer capability IE of 3GPP TS 24.008 section 10.5.4.5.
 *  \param[out] msg Message buffer to which BC-IE is to be appended.
 *  \param[in] lv_only Write only LV portion (true) or TLV (false).
 *  \param[in] lld Low-level decoded BC-IE to be encoded.
 *  \returns 0 on success; negative on error.
 */
static int encode_bcap_ll(struct msgb *msg, bool lv_only,
			  const struct osmo_bcap_ll *lld)
{
	uint8_t buf[14];	/* max len with all optional octets included */
	uint8_t *cp = buf;
	uint8_t octet_3 = 0;
	uint8_t n, len, space_needed;

	octet_3 |= lld->rrq << 5;
	octet_3 |= lld->coding << 4;
	octet_3 |= lld->tmod << 3;
	octet_3 |= lld->itc;
	switch (lld->itc) {
	case GSM48_BCAP_ITCAP_SPEECH:
		if (lld->speech.num_vers > OSMO_BCAP_MAX_SPEECH_VER)
			return -EINVAL;
		for (n = 0; n < lld->speech.num_vers; n++) {
			*cp++ = octet_3;
			octet_3 = lld->speech.vers[n];
			if (n == 0 && lld->speech.ctm)
				octet_3 |= 0x20;
		}
		octet_3 |= 0x80;
		*cp++ = octet_3;
		break;
	case GSM48_BCAP_ITCAP_UNR_DIG_INF:
	case GSM48_BCAP_ITCAP_3k1_AUDIO:
	case GSM48_BCAP_ITCAP_FAX_G3:
	case GSM48_BCAP_ITCAP_OTHER:
		if (lld->data.extent_of_5 > OSMO_BCAP_OCT5_MAX_EXT)
			return -EINVAL;
		if (lld->data.extent_of_6 > OSMO_BCAP_OCT6_MAX_EXT)
			return -EINVAL;
		octet_3 |= 0x80;
		*cp++ = octet_3;
		*cp++ = lld->data.octet_4;
		*cp++ = lld->data.octet_5;
		for (n = 0; n < lld->data.extent_of_5; n++)
			*cp++ = lld->data.octet_5_ext[n];
		*cp++ = lld->data.octet_6;
		for (n = 0; n < lld->data.extent_of_6; n++)
			*cp++ = lld->data.octet_6_ext[n];
		if (lld->data.have_octet_7)
			*cp++ = lld->data.octet_7;
		break;
	default:
		return -EOPNOTSUPP;
	}

	len = cp - buf;
	space_needed = lv_only ? len + 1 : len + 2;
	if (msgb_tailroom(msg) < space_needed)
		return -ENOSPC;
	if (lv_only)
		msgb_lv_put(msg, len, buf);
	else
		msgb_tlv_put(msg, GSM48_IE_BEARER_CAP, len, buf);
	return 0;
}

static void bcap_speech_dec_phase1_logic(struct osmo_bearer_cap *bc)
{
	switch (bc->rrq) {
	case GSM48_BCAP_RRQ_FR_ONLY:
		bc->speech.vers[0] = GSM48_BCAP_SV_FR;
		bc->speech.num_vers = 1;
		break;
	case GSM48_BCAP_RRQ_DUAL_HR:
		bc->speech.vers[0] = GSM48_BCAP_SV_HR;
		bc->speech.vers[1] = GSM48_BCAP_SV_FR;
		bc->speech.num_vers = 2;
		break;
	case GSM48_BCAP_RRQ_DUAL_FR:
		bc->speech.vers[0] = GSM48_BCAP_SV_FR;
		bc->speech.vers[1] = GSM48_BCAP_SV_HR;
		bc->speech.num_vers = 2;
		break;
	}
}

static void bcap_hl_decode_data(struct osmo_bcap_data *hld,
				const struct osmo_bcap_data_ll *lld)
{
	/* fields from octet 4 */
	hld->compress = (lld->octet_4 & 0x40) >> 6;
	hld->structure = (lld->octet_4 & 0x30) >> 4;
	hld->duplex = (lld->octet_4 & 0x08) >> 3;
	hld->config = (lld->octet_4 & 0x04) >> 2;
	hld->nirr = (lld->octet_4 & 0x02) >> 1;
	hld->establish = lld->octet_4 & 0x01;
	/* fields from octet 5 */
	hld->rate_adaption = (lld->octet_5 & 0x18) >> 3;
	hld->sig_access = lld->octet_5 & 0x07;
	/* fields from octet 5a */
	if (lld->extent_of_5 >= 1) {
		hld->other_itc = (lld->octet_5_ext[0] & 0x60) >> 5;
		hld->other_ra = (lld->octet_5_ext[0] & 0x18) >> 3;
	}
	/* fields from octet 5b */
	if (lld->extent_of_5 >= 2)
		hld->v120_params = lld->octet_5_ext[1] & 0x7F;
	/* fields from octet 6 */
	hld->uil1p = (lld->octet_6 & 0x1E) >> 1;
	hld->async = lld->octet_6 & 0x01;
	/* fields from octet 6a */
	hld->stop_bits_ind = (lld->octet_6_ext[0] & 0x40) >> 6;
	hld->v110_negot = (lld->octet_6_ext[0] & 0x20) >> 5;
	hld->data_bits_ind = (lld->octet_6_ext[0] & 0x10) >> 4;
	hld->user_rate = lld->octet_6_ext[0] & 0x0F;
	/* fields from octet 6b */
	hld->interm_rate = (lld->octet_6_ext[1] & 0x60) >> 5;
	hld->nic_tx = (lld->octet_6_ext[1] & 0x10) >> 4;
	hld->nic_rx = (lld->octet_6_ext[1] & 0x08) >> 3;
	hld->parity = lld->octet_6_ext[1] & 0x07;
	/* fields from octet 6c */
	hld->transp = (lld->octet_6_ext[2] & 0x60) >> 5;
	hld->modem_type = lld->octet_6_ext[2] & 0x1F;
	/* fields from octet 6d */
	if (lld->extent_of_6 >= 4) {
		hld->other_modem_type = (lld->octet_6_ext[3] & 0x60) >> 5;
		hld->fnur = lld->octet_6_ext[3] & 0x1F;
	}
	/* fields from octet 6e */
	if (lld->extent_of_6 >= 5) {
		hld->accept_tchf144 = (lld->octet_6_ext[4] & 0x40) >> 6;
		hld->accept_tchf96 = (lld->octet_6_ext[4] & 0x10) >> 4;
		hld->accept_tchf48 = (lld->octet_6_ext[4] & 0x08) >> 3;
		hld->max_tch_minus1 = lld->octet_6_ext[4] & 0x07;
	}
	/* fields from octet 6f */
	if (lld->extent_of_6 >= 6) {
		hld->uimi = (lld->octet_6_ext[5] & 0x70) >> 4;
		hld->waiur = lld->octet_6_ext[5] & 0x0F;
	}
	/* fields from octet 6g */
	if (lld->extent_of_6 >= 7) {
		hld->accept_tchf288 = (lld->octet_6_ext[6] & 0x40) >> 6;
		hld->accept_tchf320 = (lld->octet_6_ext[6] & 0x20) >> 5;
		hld->accept_tchf432 = (lld->octet_6_ext[6] & 0x10) >> 4;
		hld->asymmetry = (lld->octet_6_ext[6] & 0x0C) >> 2;
	}
	/* fields from octet 7 */
	if (lld->have_octet_7) {
		hld->uil2p = lld->octet_7 & 0x1F;
		hld->have_uil2p = true;
	}
}

/*! High-level decode bearer capability IE of 3GPP TS 24.008 section 10.5.4.5.
 *  \param[out] bc Caller-provided memory for decoded output.
 *  \param[in] ie_val Value part of the received BC-IE.
 *  \param[in] ie_len Length of the received BC-IE value part.
 *  \param[in] for_ms True if decoding is done for GSM MS (network to MS
 *  direction) or false if decoding is done for an MSC (MS to network dir).
 *  \returns 0 on success; negative on error.
 */
int osmo_gsm48_decode_bcap(struct osmo_bearer_cap *bc, const uint8_t *ie_val,
			   uint8_t ie_len, bool for_ms)
{
	struct osmo_bcap_ll lld;
	int rc;

	memset(bc, 0, sizeof(struct osmo_bearer_cap));
	rc = decode_bcap_ll(&lld, ie_val, ie_len);
	if (rc < 0)
		return rc;
	bc->itc = lld.itc;
	bc->tmod = lld.tmod;
	bc->coding = lld.coding;
	bc->rrq = lld.rrq;
	switch (lld.itc) {
	case GSM48_BCAP_ITCAP_SPEECH:
		/* Table 10.5.103/3GPP TS 24.008, note at the very bottom
		 * of the table:
		 *
		 *   Octet(s) 3a etc. network to MS direction
		 *
		 *   The octet(s) 3a etc. shall be ignored by the MS.
		 *
		 * Given this strong "shall" language in the spec, block
		 * the passage of this speech version list in high-level
		 * decoding on behalf of MS, to prevent misunderstanding
		 * errors by downstream developers using this API.
		 *
		 * Furthermore if this "artificial suppression" logic
		 * were removed, bcap_speech_dec_phase1_logic() would get
		 * called in the normal case when the network sends no
		 * speech version list, and would give the MS application
		 * a misleading impression that the network specifically
		 * requested FRv1.
		 */
		if (!for_ms) {
			if (lld.speech.num_vers != 0) {
				memcpy(&bc->speech, &lld.speech,
					sizeof(struct osmo_bcap_speech));
			} else {
				bcap_speech_dec_phase1_logic(bc);
			}
		}
		break;
	case GSM48_BCAP_ITCAP_UNR_DIG_INF:
	case GSM48_BCAP_ITCAP_3k1_AUDIO:
	case GSM48_BCAP_ITCAP_FAX_G3:
	case GSM48_BCAP_ITCAP_OTHER:
		/* octets 6a, 6b and 6c are mandatory */
		if (lld.data.extent_of_6 < 3)
			return -EINVAL;
		bcap_hl_decode_data(&bc->data, &lld.data);
		break;
	default:
		return -EOPNOTSUPP;
	}
	return 0;
}

static void bcap_enc_trim_6d_6g(struct osmo_bcap_data_ll *lld,
				bool ms_rules_6d_6e)
{
	if (lld->octet_6_ext[6]) {
		lld->octet_6_ext[6] |= 0x80;
		lld->extent_of_6 = 7;
		return;
	}
	if (lld->octet_6_ext[5]) {
		lld->octet_6_ext[5] |= 0x80;
		lld->extent_of_6 = 6;
		return;
	}
	if (lld->octet_6_ext[4]) {
		lld->octet_6_ext[4] |= 0x80;
		lld->extent_of_6 = 5;
		return;
	}
	if (lld->octet_6_ext[3]) {
		if (ms_rules_6d_6e) {
			lld->octet_6_ext[4] |= 0x80;
			lld->extent_of_6 = 5;
		} else {
			lld->octet_6_ext[3] |= 0x80;
			lld->extent_of_6 = 4;
		}
		return;
	}
	lld->octet_6_ext[2] |= 0x80;
	lld->extent_of_6 = 3;
}

static void bcap_hl_encode_data(struct osmo_bcap_data_ll *lld,
				const struct osmo_bcap_data *hld,
				enum gsm48_bcap_itcap itcap, bool for_ms)
{
	lld->octet_4 = 0x80;
	lld->octet_4 |= hld->compress << 6;
	lld->octet_4 |= hld->structure << 4;
	lld->octet_4 |= hld->duplex << 3;
	lld->octet_4 |= hld->config << 2;
	lld->octet_4 |= hld->nirr << 1;
	lld->octet_4 |= hld->establish;
	lld->octet_5 = 0;
	lld->octet_5 |= hld->rate_adaption << 3;
	lld->octet_5 |= hld->sig_access;
	if (itcap == GSM48_BCAP_ITCAP_OTHER ||
	    hld->rate_adaption == GSM48_BCAP_RA_OTHER) {
		lld->octet_5_ext[0] = 0;
		lld->octet_5_ext[0] |= (hld->other_itc) << 5;
		lld->octet_5_ext[0] |= (hld->other_ra) << 3;
		if (hld->rate_adaption == GSM48_BCAP_RA_OTHER &&
		    hld->other_ra == GSM48_BCAP_OTHER_RA_V120) {
			lld->octet_5_ext[1] = 0x80 | hld->v120_params;
			lld->extent_of_5 = 2;
		} else {
			lld->octet_5_ext[0] |= 0x80;
			lld->extent_of_5 = 1;
		}
	} else {
		lld->octet_5 |= 0x80;
		lld->extent_of_5 = 0;
	}
	lld->octet_6 = 0x20;
	lld->octet_6 |= hld->uil1p << 1;
	lld->octet_6 |= hld->async;
	lld->octet_6_ext[0] = 0;
	lld->octet_6_ext[0] |= hld->stop_bits_ind << 6;
	lld->octet_6_ext[0] |= hld->v110_negot << 5;
	lld->octet_6_ext[0] |= hld->data_bits_ind << 4;
	lld->octet_6_ext[0] |= hld->user_rate;
	lld->octet_6_ext[1] = 0;
	lld->octet_6_ext[1] |= hld->interm_rate << 5;
	lld->octet_6_ext[1] |= hld->nic_tx << 4;
	lld->octet_6_ext[1] |= hld->nic_rx << 3;
	lld->octet_6_ext[1] |= hld->parity;
	lld->octet_6_ext[2] = 0;
	lld->octet_6_ext[2] |= hld->transp << 5;
	lld->octet_6_ext[2] |= hld->modem_type;
	/* Octets 6d through 6g: fill out all of them initially,
	 * then trim any unused ones. */
	lld->octet_6_ext[3] = 0;
	lld->octet_6_ext[3] |= hld->other_modem_type << 5;
	lld->octet_6_ext[3] |= hld->fnur;
	lld->octet_6_ext[4] = 0;
	if (for_ms) {
		lld->octet_6_ext[4] |= hld->accept_tchf144 << 6;
		lld->octet_6_ext[4] |= hld->accept_tchf96 << 4;
		lld->octet_6_ext[4] |= hld->accept_tchf48 << 3;
		lld->octet_6_ext[4] |= hld->max_tch_minus1;
	}
	lld->octet_6_ext[5] = 0;
	lld->octet_6_ext[5] |= hld->uimi << 4;
	if (for_ms)
		lld->octet_6_ext[5] |= hld->waiur;
	lld->octet_6_ext[6] = 0;
	if (for_ms) {
		lld->octet_6_ext[6] |= hld->accept_tchf288 << 6;
		lld->octet_6_ext[6] |= hld->accept_tchf320 << 5;
		lld->octet_6_ext[6] |= hld->accept_tchf432 << 4;
		lld->octet_6_ext[6] |= hld->asymmetry << 2;
	}
	bcap_enc_trim_6d_6g(lld, for_ms);
	if (hld->have_uil2p) {
		lld->octet_7 = 0xC0 | hld->uil2p;
		lld->have_octet_7 = true;
	} else {
		lld->have_octet_7 = false;
	}
}

/*! High-level encode bearer capability IE of 3GPP TS 24.008 section 10.5.4.5.
 *  \param[out] msg Message buffer to which BC-IE is to be appended.
 *  \param[in] lv_only Write only LV portion (true) or TLV (false).
 *  \param[in] bc High-level decoded BC-IE to be encoded.
 *  \param[in] for_ms True if encoding is done for GSM MS (MS to network
 *  direction) or false if encoding is done for an MSC (network to MS dir).
 *  \returns 0 on success; negative on error.
 */
int osmo_gsm48_encode_bcap(struct msgb *msg, bool lv_only,
			   const struct osmo_bearer_cap *bc, bool for_ms)
{
	struct osmo_bcap_ll lld;

	lld.itc = bc->itc;
	lld.tmod = bc->tmod;
	lld.coding = bc->coding;
	if (for_ms)
		lld.rrq = bc->rrq;
	else
		lld.rrq = GSM48_BCAP_RRQ_SPARE_NETWORK_TO_MS;
	switch (lld.itc) {
	case GSM48_BCAP_ITCAP_SPEECH:
		if (for_ms) {
			memcpy(&lld.speech, &bc->speech,
				sizeof(struct osmo_bcap_speech));
		} else {
			memset(&lld.speech, 0, sizeof(struct osmo_bcap_speech));
		}
		break;
	case GSM48_BCAP_ITCAP_UNR_DIG_INF:
	case GSM48_BCAP_ITCAP_3k1_AUDIO:
	case GSM48_BCAP_ITCAP_FAX_G3:
	case GSM48_BCAP_ITCAP_OTHER:
		bcap_hl_encode_data(&lld.data, &bc->data, lld.itc, for_ms);
		break;
	default:
		return -EOPNOTSUPP;
	}
	return encode_bcap_ll(msg, lv_only, &lld);
}

static void bcap_data_set_default(struct osmo_bearer_cap *bc)
{
	/* Apply all BC parameter defaults listed in 3GPP TS 27.001 Table B.5.
	 * For many parameters the zeroing memset does this job - now set
	 * the remaining ones. */
	bc->data.structure = GSM48_BCAP_STRUCT_UNSTRUCT;
	bc->data.duplex = GSM48_BCAP_DUPLEX_FULL;
	bc->data.sig_access = GSM48_BCAP_SA_I440_I450;
	bc->data.stop_bits_ind = GSM48_BCAP_NSB_1;
	bc->data.data_bits_ind = GSM48_BCAP_NDB_8;
	bc->data.user_rate = GSM48_BCAP_UR_9600;
	bc->data.interm_rate = GSM48_BCAP_IR_16k;
	bc->data.parity = GSM48_BCAP_PAR_NONE;
	/* Table B.5 does not list an official default for CE parameter,
	 * but for S the default is listed as Unstructured.  Therefore,
	 * default CE to Transparent to match. */
	bc->data.transp = GSM48_BCAP_TR_TRANSP;
}

/*! Initialize bearer capability IE structure with sane defaults.
 *  \param[out] bc High-level decoded BC-IE structure to be initialized.
 *  \param[in] itc Information transfer capability for which the BC-IE
 *  should be initialized.
 *  \returns 0 on success; negative on error.
 *
 * The initialization consists principally of all parameters of 3GPP TS 27.001
 * Table B.5 being set to the defaults listed in that table, but we also set
 * some defaults of our own:
 *
 * - ITC of "other" means RDI, as no others are defined;
 * - For UDI and RDI, Rate Adaption defaults to V.110;
 * - For 3.1 kHz audio external to PLMN, Modem Type defaults to V.32;
 * - SA defaults to Sync for fax and Async for all other data modes;
 * - CE defaults to Transparent for all data modes.
 *
 * This API can be used by both MS and MSC, initializing BC-IE for both
 * MS->network and network->MS directions.
 */
int osmo_gsm48_bcap_init(struct osmo_bearer_cap *bc, enum gsm48_bcap_itcap itc)
{
	memset(bc, 0, sizeof(struct osmo_bearer_cap));
	bc->itc = itc;
	bc->tmod = GSM48_BCAP_TMOD_CIRCUIT;
	bc->coding = GSM48_BCAP_CODING_GSM_STD;
	/* The only valid value in network->MS direction, and the safest
	 * default in MS->network direction. */
	bc->rrq = GSM48_BCAP_RRQ_FR_ONLY;

	switch (itc) {
	case GSM48_BCAP_ITCAP_SPEECH:
		/* In network->MS direction, nothing more needs to be set.
		 * In MS->network direction, the MS needs to fill in
		 * whichever speech codec versions it supports, then call
		 * osmo_gsm48_bcap_apply_ms_rules(). */
		break;
	case GSM48_BCAP_ITCAP_OTHER:
		bc->data.other_itc = GSM48_BCAP_OTHER_ITC_RDI;
		/* FALL THRU */
	case GSM48_BCAP_ITCAP_UNR_DIG_INF:
		bcap_data_set_default(bc);
		bc->data.async = GSM48_BCAP_SA_ASYNC;
		bc->data.rate_adaption = GSM48_BCAP_RA_V110_X30;
		break;
	case GSM48_BCAP_ITCAP_3k1_AUDIO:
		bcap_data_set_default(bc);
		bc->data.async = GSM48_BCAP_SA_ASYNC;
		/* The default UR (official per GSM 07.01 Table B.5) is
		 * 9.6 kbit/s.  The corresponding modem type is V.32. */
		bc->data.modem_type = GSM48_BCAP_MT_V32;
		break;
	case GSM48_BCAP_ITCAP_FAX_G3:
		bcap_data_set_default(bc);
		bc->data.async = GSM48_BCAP_SA_SYNC;
		break;
	default:
		return -EOPNOTSUPP;
	}
	return 0;
}

/*! Apply rules for MS->network direction to GSM 04.08 bearer capability IE
 *  prior to encoding.
 *  \param[in/out] bc High-level decoded BC-IE to be preened.
 *  \returns 0 on success; negative on error.
 *
 * If the information transfer capability is anything other than speech,
 * this function does nothing.  However, if a speech call is to be made,
 * the MS implementation calling this API needs to fill out the BC-IE
 * structure as follows:
 *
 * - List all supported GSM speech codecs in the usual part of the struct,
 *   in whatever order of preference you wish to indicate, but with FRv1
 *   always included per GSM spec rules;
 *
 * - Leave the radio channel requirement field uninitialized.
 *
 * This function fills out the radio channel req field based on the indicated
 * preference-ordered speech version list, and then conditionally deletes
 * that speech version list if it includes only FRv1 and HRv1, as called for
 * in 3GPP TS 24.008 section 10.5.4.5.1.
 *
 * A GSM MS application will typically first compose its desired BC-IE
 * internally, then call osmo_gsm48_encode_bcap() to encode it.  The present
 * _optional_ API is intended for the composing stage, not the encoding stage,
 * and it is optional in that some developer/research-oriented GSM MS
 * may provide ability to intentionally violate these rules for network
 * testing, in which case the call to the present function will be skipped.
 */
int osmo_gsm48_bcap_apply_ms_rules(struct osmo_bearer_cap *bc)
{
	int s;
	int fr_pos = -1, hr_pos = -1;
	bool newer_codecs = false;

	/* preening is needed only for speech calls */
	if (bc->itc != GSM48_BCAP_ITCAP_SPEECH)
		return 0;

	/* find FRv1 and HRv1 in the caller-filled speech version list */
	for (s = 0; s < bc->speech.num_vers; s++) {
		switch (bc->speech.vers[s]) {
		case GSM48_BCAP_SV_FR:
			if (fr_pos >= 0)	/* duplicates invalid */
				return -EINVAL;
			fr_pos = s;
			break;
		case GSM48_BCAP_SV_HR:
			if (hr_pos >= 0)	/* duplicates invalid */
				return -EINVAL;
			hr_pos = s;
			break;
		default:
			newer_codecs = true;
			break;
		}
	}
	/* FRv1 support is mandatory */
	if (fr_pos < 0)
		return -EINVAL;

	/* Radio channel req bits are for ancient GSM networks that predate
	 * the addition of octets 3a etc: they indicate the v1-only subset
	 * of the full speech version list. */
	if (hr_pos < 0)
		bc->rrq = GSM48_BCAP_RRQ_FR_ONLY;
	else if (fr_pos < hr_pos)
		bc->rrq = GSM48_BCAP_RRQ_DUAL_FR;
	else
		bc->rrq = GSM48_BCAP_RRQ_DUAL_HR;

	/* TS 24.008 section 10.5.4.5.1 says that octets 3a etc "shall"
	 * be included only if the MS supports either CTM text telephony
	 * or at least one newer-than-v1 speech codec.  Other GSM MS
	 * implementations with available source code don't follow this
	 * stipulation, probably on the reasoning that if the code
	 * implementation is new enough to know about octets 3a etc,
	 * then the product it goes into will support at least EFR
	 * if not AMR - but let's honor the word of the spec
	 * for brownie points. */
	if (!newer_codecs && !bc->speech.ctm)
		bc->speech.num_vers = 0;	/* empty list => no octet 3a */
	return 0;
}

/*! Decode TS 04.08 Call Control Capabilities IE (10.5.4.5a)
 *  \param[out] ccap Caller-provided memory for decoded CC capabilities
 *  \param[in] lv Length-Value of IE
 *  \returns 0 on success; negative on error */
int gsm48_decode_cccap(struct gsm_mncc_cccap *ccap, const uint8_t *lv)
{
	uint8_t in_len = lv[0];

	if (in_len < 1)
		return -EINVAL;

	/* octet 3 */
	ccap->dtmf = lv[1] & 0x01;
	ccap->pcp = (lv[1] & 0x02) >> 1;

	return 0;
}

/*! Encodoe TS 04.08 Call Control Capabilities (10.5.4.5a)
 *  \param[out] msg Message Buffer to which to append IE (as TLV)
 *  \param[in] ccap Decoded CC Capabilities to be encoded
 *  \returns 0 on success; negative on error */
int gsm48_encode_cccap(struct msgb *msg,
			const struct gsm_mncc_cccap *ccap)
{
	uint8_t lv[2];

	lv[0] = 1;
	lv[1] = 0;
	if (ccap->dtmf)
		lv [1] |= 0x01;
	if (ccap->pcp)
		lv [1] |= 0x02;

	msgb_tlv_put(msg, GSM48_IE_CC_CAP, lv[0], lv+1);

	return 0;
}

/*! Decode TS 04.08 Called Party BCD Number IE (10.5.4.7)
 *  \param[out] called Caller-provided memory for decoded number
 *  \param[in] lv Length-Value portion of IE
 *  \returns 0 on success; negative on error */
int gsm48_decode_called(struct gsm_mncc_number *called,
			 const uint8_t *lv)
{
	uint8_t in_len = lv[0];

	if (in_len < 1)
		return -EINVAL;

	/* octet 3 */
	called->plan = lv[1] & 0x0f;
	called->type = (lv[1] & 0x70) >> 4;

	/* octet 4..N */
	gsm48_decode_bcd_number(called->number, sizeof(called->number), lv, 1);

	return 0;
}

/*! Encode TS 04.08 Called Party IE (10.5.4.7)
 *  \param[out] msg Mesage Buffer to which to append IE (as TLV)
 *  \param[in] called MNCC Number to encode/append
 *  \returns 0 on success; negative on error */
int gsm48_encode_called(struct msgb *msg,
			 const struct gsm_mncc_number *called)
{
	uint8_t lv[18];
	int ret;

	/* octet 3 */
	lv[1] = 0x80; /* no extension */
	lv[1] |= called->plan;
	lv[1] |= called->type << 4;

	/* octet 4..N, octet 2 */
	ret = gsm48_encode_bcd_number(lv, sizeof(lv), 1, called->number);
	if (ret < 0)
		return ret;

	msgb_tlv_put(msg, GSM48_IE_CALLED_BCD, lv[0], lv+1);

	return 0;
}

/*! Decode TS 04.08 Caller ID
 *  \param[out] callerid Caller-provided memory for decoded number
 *  \param[in] lv Length-Value portion of IE
 *  \returns 0 on success; negative on error */
int gsm48_decode_callerid(struct gsm_mncc_number *callerid,
			 const uint8_t *lv)
{
	uint8_t in_len = lv[0];
	int i = 1;

	if (in_len < 1)
		return -EINVAL;

	/* octet 3 */
	callerid->plan = lv[1] & 0x0f;
	callerid->type = (lv[1] & 0x70) >> 4;

	/* octet 3a */
	if (!(lv[1] & 0x80)) {
		if (in_len < 2)
			return -EINVAL;
		callerid->screen = lv[2] & 0x03;
		callerid->present = (lv[2] & 0x60) >> 5;
		i = 2;
	}

	/* octet 4..N */
	gsm48_decode_bcd_number(callerid->number, sizeof(callerid->number), lv, i);

	return 0;
}

/*! Encode TS 04.08 Caller ID IE
 *  \param[out] msg Mesage Buffer to which to append IE (as TLV)
 *  \param[in] ie IE Identifier (tag)
 *  \param[in] max_len maximum generated output in bytes
 *  \param[in] callerid MNCC Number to encode/append
 *  \returns 0 on success; negative on error */
int gsm48_encode_callerid(struct msgb *msg, int ie, int max_len,
			   const struct gsm_mncc_number *callerid)
{
	uint8_t lv[max_len - 1];
	int h_len = 1;
	int ret;

	/* octet 3 */
	lv[1] = callerid->plan;
	lv[1] |= callerid->type << 4;

	if (callerid->present || callerid->screen) {
		/* octet 3a */
		lv[2] = callerid->screen;
		lv[2] |= callerid->present << 5;
		lv[2] |= 0x80;
		h_len++;
	} else
		lv[1] |= 0x80;

	/* octet 4..N, octet 2 */
	ret = gsm48_encode_bcd_number(lv, sizeof(lv), h_len, callerid->number);
	if (ret < 0)
		return ret;

	msgb_tlv_put(msg, ie, lv[0], lv+1);

	return 0;
}

/*! Decode TS 04.08 Cause IE (10.5.4.11)
 *  \param[out] cause Caller-provided memory for output
 *  \param[in] lv LV portion of Cause IE
 *  \returns 0 on success; negative on error */
int gsm48_decode_cause(struct gsm_mncc_cause *cause,
			const uint8_t *lv)
{
	uint8_t in_len = lv[0];
	int i;

	if (in_len < 2)
		return -EINVAL;

	cause->diag_len = 0;

	/* octet 3 */
	cause->location = lv[1] & 0x0f;
	cause->coding = (lv[1] & 0x60) >> 5;

	i = 1;
	if (!(lv[i] & 0x80)) {
		i++; /* octet 3a */
		if (in_len < i+1)
			return 0;
		cause->rec = 1;
		cause->rec_val = lv[i] & 0x7f;
	}
	i++;

	/* octet 4 */
	cause->value = lv[i] & 0x7f;
	i++;

	if (in_len < i) /* no diag */
		return 0;

	if (in_len - (i-1) > 32) /* maximum 32 octets */
		return 0;

	/* octet 5-N */
	memcpy(cause->diag, lv + i, in_len - (i-1));
	cause->diag_len = in_len - (i-1);

	return 0;
}

/*! Encode TS 04.08 Cause IE (10.5.4.11)
 *  \param[out] msg Message Buffer to which to append IE
 *  \param[in] lv_only Encode as LV (1) or TLV (0)
 *  \param[in] cause Cause value to be encoded
 *  \returns 0 on success; negative on error */
int gsm48_encode_cause(struct msgb *msg, int lv_only,
			const struct gsm_mncc_cause *cause)
{
	uint8_t lv[32+4];
	int i;

	if (cause->diag_len > 32)
		return -EINVAL;

	/* octet 3 */
	lv[1] = cause->location;
	lv[1] |= cause->coding << 5;

	i = 1;
	if (cause->rec) {
		i++; /* octet 3a */
		lv[i] = cause->rec_val;
	}
	lv[i] |= 0x80; /* end of octet 3 */

	/* octet 4 */
	i++;
	lv[i] = 0x80 | cause->value;

	/* octet 5-N */
	if (cause->diag_len) {
		memcpy(lv + i, cause->diag, cause->diag_len);
		i += cause->diag_len;
	}

	lv[0] = i;
	if (lv_only)
		msgb_lv_put(msg, lv[0], lv+1);
	else
		msgb_tlv_put(msg, GSM48_IE_CAUSE, lv[0], lv+1);

	return 0;
}

/*! Decode TS 04.08 Calling Number IE (10.5.4.9) */
int gsm48_decode_calling(struct gsm_mncc_number *calling,
			 const uint8_t *lv)
{
	return gsm48_decode_callerid(calling, lv);
}

/*! Encode TS 04.08 Calling Number IE (10.5.4.9) */
int gsm48_encode_calling(struct msgb *msg, 
			  const struct gsm_mncc_number *calling)
{
	return gsm48_encode_callerid(msg, GSM48_IE_CALLING_BCD, 14, calling);
}

/*! Decode TS 04.08 Connected Number IE (10.5.4.13) */
int gsm48_decode_connected(struct gsm_mncc_number *connected,
			 const uint8_t *lv)
{
	return gsm48_decode_callerid(connected, lv);
}

/*! Encode TS 04.08 Connected Number IE (10.5.4.13) */
int gsm48_encode_connected(struct msgb *msg,
			    const struct gsm_mncc_number *connected)
{
	return gsm48_encode_callerid(msg, GSM48_IE_CONN_BCD, 14, connected);
}

/*! Decode TS 04.08 Redirecting Number IE (10.5.4.21b) */
int gsm48_decode_redirecting(struct gsm_mncc_number *redirecting,
			 const uint8_t *lv)
{
	return gsm48_decode_callerid(redirecting, lv);
}

/*! Encode TS 04.08 Redirecting Number IE (10.5.4.21b) */
int gsm48_encode_redirecting(struct msgb *msg,
			      const struct gsm_mncc_number *redirecting)
{
	return gsm48_encode_callerid(msg, GSM48_IE_REDIR_BCD, 19, redirecting);
}

/*! Decode TS 04.08 Facility IE (10.5.4.15) */
int gsm48_decode_facility(struct gsm_mncc_facility *facility,
			   const uint8_t *lv)
{
	uint8_t in_len = lv[0];

	if (in_len < 1)
		return -EINVAL;

	if (in_len > sizeof(facility->info))
		return -EINVAL;

	memcpy(facility->info, lv+1, in_len);
	facility->len = in_len;

	return 0;
}

/*! Encode TS 04.08 Facility IE (10.5.4.15) */
int gsm48_encode_facility(struct msgb *msg, int lv_only,
			   const struct gsm_mncc_facility *facility)
{
	uint8_t lv[GSM_MAX_FACILITY + 1];

	if (facility->len < 1 || facility->len > GSM_MAX_FACILITY)
		return -EINVAL;

	memcpy(lv+1, facility->info, facility->len);
	lv[0] = facility->len;
	if (lv_only)
		msgb_lv_put(msg, lv[0], lv+1);
	else
		msgb_tlv_put(msg, GSM48_IE_FACILITY, lv[0], lv+1);

	return 0;
}

/*! Decode TS 04.08 Notify IE (10.5.4.20) */
int gsm48_decode_notify(int *notify, const uint8_t *v)
{
	*notify = v[0] & 0x7f;

	return 0;
}

/*! Encode TS 04.08 Notify IE (10.5.4.20) */
int gsm48_encode_notify(struct msgb *msg, int notify)
{
	msgb_v_put(msg, notify | 0x80);

	return 0;
}

/*! Decode TS 04.08 Signal IE (10.5.4.23) */
int gsm48_decode_signal(int *signal, const uint8_t *v)
{
	*signal = v[0];

	return 0;
}

/*! Encode TS 04.08 Signal IE (10.5.4.23) */
int gsm48_encode_signal(struct msgb *msg, int signal)
{
	msgb_tv_put(msg, GSM48_IE_SIGNAL, signal);

	return 0;
}

/*! Decode TS 04.08 Keypad IE (10.5.4.17) */
int gsm48_decode_keypad(int *keypad, const uint8_t *lv)
{
	uint8_t in_len = lv[0];

	if (in_len < 1)
		return -EINVAL;

	*keypad = lv[1] & 0x7f;

	return 0;
}

/*! Encode TS 04.08 Keypad IE (10.5.4.17) */
int gsm48_encode_keypad(struct msgb *msg, int keypad)
{
	msgb_tv_put(msg, GSM48_IE_KPD_FACILITY, keypad);

	return 0;
}

/*! Decode TS 04.08 Progress IE (10.5.4.21) */
int gsm48_decode_progress(struct gsm_mncc_progress *progress,
			   const uint8_t *lv)
{
	uint8_t in_len = lv[0];

	if (in_len < 2)
		return -EINVAL;

	progress->coding = (lv[1] & 0x60) >> 5;
	progress->location = lv[1] & 0x0f;
	progress->descr = lv[2] & 0x7f;

	return 0;
}

/*! Encode TS 04.08 Progress IE (10.5.4.21) */
int gsm48_encode_progress(struct msgb *msg, int lv_only,
			   const struct gsm_mncc_progress *p)
{
	uint8_t lv[3];

	lv[0] = 2;
	lv[1] = 0x80 | ((p->coding & 0x3) << 5) | (p->location & 0xf);
	lv[2] = 0x80 | (p->descr & 0x7f);
	if (lv_only)
		msgb_lv_put(msg, lv[0], lv+1);
	else
		msgb_tlv_put(msg, GSM48_IE_PROGR_IND, lv[0], lv+1);

	return 0;
}

/*! Decode TS 04.08 User-User IE (10.5.4.25) */
int gsm48_decode_useruser(struct gsm_mncc_useruser *uu,
			   const uint8_t *lv)
{
	uint8_t in_len = lv[0];
	char *info = uu->info;
	int info_len = sizeof(uu->info);
	int i;

	if (in_len < 1)
		return -EINVAL;

	uu->proto = lv[1];

	for (i = 2; i <= in_len; i++) {
		info_len--;
		if (info_len <= 1)
			break;
		*info++ = lv[i];
	}
	if (info_len >= 1)
		*info++ = '\0';

	return 0;
}

/*! Encode TS 04.08 User-User IE (10.5.4.25) */
int gsm48_encode_useruser(struct msgb *msg, int lv_only,
			   const struct gsm_mncc_useruser *uu)
{
	uint8_t lv[GSM_MAX_USERUSER + 2];

	if (strlen(uu->info) > GSM_MAX_USERUSER)
		return -EINVAL;

	lv[0] = 1 + strlen(uu->info);
	lv[1] = uu->proto;
	memcpy(lv + 2, uu->info, strlen(uu->info));
	if (lv_only)
		msgb_lv_put(msg, lv[0], lv+1);
	else
		msgb_tlv_put(msg, GSM48_IE_USER_USER, lv[0], lv+1);

	return 0;
}

/*! Decode TS 04.08 SS Version IE (10.5.4.24) */
int gsm48_decode_ssversion(struct gsm_mncc_ssversion *ssv,
			    const uint8_t *lv)
{
	uint8_t in_len = lv[0];

	if (in_len < 1 || in_len > sizeof(ssv->info))
		return -EINVAL;

	memcpy(ssv->info, lv + 1, in_len);
	ssv->len = in_len;

	return 0;
}

/*! Encode TS 04.08 SS Version IE (10.5.4.24) */
int gsm48_encode_ssversion(struct msgb *msg,
			   const struct gsm_mncc_ssversion *ssv)
{
	uint8_t lv[GSM_MAX_SSVERSION + 1];

	if (ssv->len > GSM_MAX_SSVERSION)
		return -EINVAL;

	lv[0] = ssv->len;
	memcpy(lv + 1, ssv->info, ssv->len);
	msgb_tlv_put(msg, GSM48_IE_SS_VERS, lv[0], lv+1);

	return 0;
}

/* decode 'more data' does not require a function, because it has no value */

/*! Encode TS 04.08 More Data IE (10.5.4.19) */
int gsm48_encode_more(struct msgb *msg)
{
	uint8_t *ie;

	ie = msgb_put(msg, 1);
	ie[0] = GSM48_IE_MORE_DATA;

	return 0;
}

static int32_t smod(int32_t n, int32_t m)
{
	int32_t res;

	res = n % m;

	if (res <= 0)
		res += m;

	return res;
}

/*! Decode TS 04.08 Cell Channel Description IE (10.5.2.1b) and other frequency lists
 *  \param[out] f Caller-provided output memory, an array of 1024 elements
 *  \param[in] cd Cell Channel Description IE
 *  \param[in] len Length of \a cd in bytes
 *  \returns 0 on success; negative on error */
int gsm48_decode_freq_list(struct gsm_sysinfo_freq *f,
			   const uint8_t *cd, uint8_t len,
			   uint8_t mask, uint8_t frqt)
{
	int i;

	/* NOTES:
	 *
	 * The Range format uses "SMOD" computation.
	 * e.g. "n SMOD m" equals "((n - 1) % m) + 1"
	 * A cascade of multiple SMOD computations is simpified:
	 * "(n SMOD m) SMOD o" equals "(((n - 1) % m) % o) + 1"
	 *
	 * The Range format uses 16 octets of data in SYSTEM INFORMATION.
	 * When used in dedicated messages, the length can be less.
	 * In this case the ranges are decoded for all frequencies that
	 * fit in the block of given length.
	 */

	/* tabula rasa */
	for (i = 0; i < 1024; i++)
		f[i].mask &= ~frqt;

	/* 00..XXX. */
	if ((cd[0] & 0xc0 & mask) == 0x00) {
		/* Bit map 0 format */
		if (len < 16)
			return -EINVAL;
		for (i = 1; i <= 124; i++)
			if ((cd[15 - ((i-1) >> 3)] & (1 << ((i-1) & 7))))
				f[i].mask |= frqt;

		return 0;
	}

	/* 10..0XX. */
	if ((cd[0] & 0xc8 & mask) == 0x80) {
		/* Range 1024 format */
		uint16_t w[17]; /* 1..16 */
		struct gsm48_range_1024 *r = (struct gsm48_range_1024 *)cd;

		if (len < 2)
			return -EINVAL;
		memset(w, 0, sizeof(w));
		if (r->f0)
			f[0].mask |= frqt;
		w[1] = (r->w1_hi << 8) | r->w1_lo;
		if (len >= 4)
			w[2] = (r->w2_hi << 1) | r->w2_lo;
		if (len >= 5)
			w[3] = (r->w3_hi << 2) | r->w3_lo;
		if (len >= 6)
			w[4] = (r->w4_hi << 2) | r->w4_lo;
		if (len >= 7)
			w[5] = (r->w5_hi << 2) | r->w5_lo;
		if (len >= 8)
			w[6] = (r->w6_hi << 2) | r->w6_lo;
		if (len >= 9)
			w[7] = (r->w7_hi << 2) | r->w7_lo;
		if (len >= 10)
			w[8] = (r->w8_hi << 1) | r->w8_lo;
		if (len >= 10)
			w[9] = r->w9;
		if (len >= 11)
			w[10] = r->w10;
		if (len >= 12)
			w[11] = (r->w11_hi << 6) | r->w11_lo;
		if (len >= 13)
			w[12] = (r->w12_hi << 5) | r->w12_lo;
		if (len >= 14)
			w[13] = (r->w13_hi << 4) | r->w13_lo;
		if (len >= 15)
			w[14] = (r->w14_hi << 3) | r->w14_lo;
		if (len >= 16)
			w[15] = (r->w15_hi << 2) | r->w15_lo;
		if (len >= 16)
			w[16] = r->w16;
		if (w[1])
			f[w[1]].mask |= frqt;
		if (w[2])
			f[smod(w[1] - 512 + w[2], 1023)].mask |= frqt;
		if (w[3])
			f[smod(w[1]       + w[3], 1023)].mask |= frqt;
		if (w[4])
			f[smod(w[1] - 512 + smod(w[2] - 256 + w[4], 511), 1023)].mask |= frqt;
		if (w[5])
			f[smod(w[1]       + smod(w[3] - 256 + w[5], 511), 1023)].mask |= frqt;
		if (w[6])
			f[smod(w[1] - 512 + smod(w[2]       + w[6], 511), 1023)].mask |= frqt;
		if (w[7])
			f[smod(w[1]       + smod(w[3]       + w[7], 511), 1023)].mask |= frqt;
		if (w[8])
			f[smod(w[1] - 512 + smod(w[2] - 256 + smod(w[4] - 128 + w[8] , 255), 511), 1023)].mask |= frqt;
		if (w[9])
			f[smod(w[1]       + smod(w[3] - 256 + smod(w[5] - 128 + w[9] , 255), 511), 1023)].mask |= frqt;
		if (w[10])
			f[smod(w[1] - 512 + smod(w[2]       + smod(w[6] - 128 + w[10], 255), 511), 1023)].mask |= frqt;
		if (w[11])
			f[smod(w[1]       + smod(w[3]       + smod(w[7] - 128 + w[11], 255), 511), 1023)].mask |= frqt;
		if (w[12])
			f[smod(w[1] - 512 + smod(w[2] - 256 + smod(w[4]       + w[12], 255), 511), 1023)].mask |= frqt;
		if (w[13])
			f[smod(w[1]       + smod(w[3] - 256 + smod(w[5]       + w[13], 255), 511), 1023)].mask |= frqt;
		if (w[14])
			f[smod(w[1] - 512 + smod(w[2]       + smod(w[6]       + w[14], 255), 511), 1023)].mask |= frqt;
		if (w[15])
			f[smod(w[1]       + smod(w[3]       + smod(w[7]       + w[15], 255), 511), 1023)].mask |= frqt;
		if (w[16])
			f[smod(w[1] - 512 + smod(w[2] - 256 + smod(w[4] - 128 + smod(w[8] - 64 + w[16], 127), 255), 511), 1023)].mask |= frqt;

		return 0;
	}
	/* 10..100. */
	if ((cd[0] & 0xce & mask) == 0x88) {
		/* Range 512 format */
		uint16_t w[18]; /* 1..17 */
		struct gsm48_range_512 *r = (struct gsm48_range_512 *)cd;

		if (len < 4)
			return -EINVAL;
		memset(w, 0, sizeof(w));
		w[0] = (r->orig_arfcn_hi << 9) | (r->orig_arfcn_mid << 1) | r->orig_arfcn_lo;
		w[1] = (r->w1_hi << 2) | r->w1_lo;
		if (len >= 5)
			w[2] = (r->w2_hi << 2) | r->w2_lo;
		if (len >= 6)
			w[3] = (r->w3_hi << 2) | r->w3_lo;
		if (len >= 7)
			w[4] = (r->w4_hi << 1) | r->w4_lo;
		if (len >= 7)
			w[5] = r->w5;
		if (len >= 8)
			w[6] = r->w6;
		if (len >= 9)
			w[7] = (r->w7_hi << 6) | r->w7_lo;
		if (len >= 10)
			w[8] = (r->w8_hi << 4) | r->w8_lo;
		if (len >= 11)
			w[9] = (r->w9_hi << 2) | r->w9_lo;
		if (len >= 11)
			w[10] = r->w10;
		if (len >= 12)
			w[11] = r->w11;
		if (len >= 13)
			w[12] = (r->w12_hi << 4) | r->w12_lo;
		if (len >= 14)
			w[13] = (r->w13_hi << 2) | r->w13_lo;
		if (len >= 14)
			w[14] = r->w14;
		if (len >= 15)
			w[15] = r->w15;
		if (len >= 16)
			w[16] = (r->w16_hi << 3) | r->w16_lo;
		if (len >= 16)
			w[17] = r->w17;
		f[w[0]].mask |= frqt;
		if (w[1])
			f[(w[0] + w[1]) % 1024].mask |= frqt;
		if (w[2])
			f[(w[0] + smod(w[1] - 256 + w[2], 511)) % 1024].mask |= frqt;
		if (w[3])
			f[(w[0] + smod(w[1]       + w[3], 511)) % 1024].mask |= frqt;
		if (w[4])
			f[(w[0] + smod(w[1] - 256 + smod(w[2] - 128 + w[4], 255), 511)) % 1024].mask |= frqt;
		if (w[5])
			f[(w[0] + smod(w[1]       + smod(w[3] - 128 + w[5], 255), 511)) % 1024].mask |= frqt;
		if (w[6])
			f[(w[0] + smod(w[1] - 256 + smod(w[2]       + w[6], 255), 511)) % 1024].mask |= frqt;
		if (w[7])
			f[(w[0] + smod(w[1]       + smod(w[3]       + w[7], 255), 511)) % 1024].mask |= frqt;
		if (w[8])
			f[(w[0] + smod(w[1] - 256 + smod(w[2] - 128 + smod(w[4] - 64 + w[8] , 127), 255), 511)) % 1024].mask |= frqt;
		if (w[9])
			f[(w[0] + smod(w[1]       + smod(w[3] - 128 + smod(w[5] - 64 + w[9] , 127), 255), 511)) % 1024].mask |= frqt;
		if (w[10])
			f[(w[0] + smod(w[1] - 256 + smod(w[2]       + smod(w[6] - 64 + w[10], 127), 255), 511)) % 1024].mask |= frqt;
		if (w[11])
			f[(w[0] + smod(w[1]       + smod(w[3]       + smod(w[7] - 64 + w[11], 127), 255), 511)) % 1024].mask |= frqt;
		if (w[12])
			f[(w[0] + smod(w[1] - 256 + smod(w[2] - 128 + smod(w[4]      + w[12], 127), 255), 511)) % 1024].mask |= frqt;
		if (w[13])
			f[(w[0] + smod(w[1]       + smod(w[3] - 128 + smod(w[5]      + w[13], 127), 255), 511)) % 1024].mask |= frqt;
		if (w[14])
			f[(w[0] + smod(w[1] - 256 + smod(w[2]       + smod(w[6]      + w[14], 127), 255), 511)) % 1024].mask |= frqt;
		if (w[15])
			f[(w[0] + smod(w[1]       + smod(w[3]       + smod(w[7]      + w[15], 127), 255), 511)) % 1024].mask |= frqt;
		if (w[16])
			f[(w[0] + smod(w[1] - 256 + smod(w[2] - 128 + smod(w[4] - 64 + smod(w[8] - 32 + w[16], 63), 127), 255), 511)) % 1024].mask |= frqt;
		if (w[17])
			f[(w[0] + smod(w[1]       + smod(w[3] - 128 + smod(w[5] - 64 + smod(w[9] - 32 + w[17], 63), 127), 255), 511)) % 1024].mask |= frqt;

		return 0;
	}
	/* 10..101. */
	if ((cd[0] & 0xce & mask) == 0x8a) {
		/* Range 256 format */
		uint16_t w[22]; /* 1..21 */
		struct gsm48_range_256 *r = (struct gsm48_range_256 *)cd;

		if (len < 4)
			return -EINVAL;
		memset(w, 0, sizeof(w));
		w[0] = (r->orig_arfcn_hi << 9) | (r->orig_arfcn_mid << 1) | r->orig_arfcn_lo;
		w[1] = (r->w1_hi << 1) | r->w1_lo;
		if (len >= 4)
			w[2] = r->w2;
		if (len >= 5)
			w[3] = r->w3;
		if (len >= 6)
			w[4] = (r->w4_hi << 5) | r->w4_lo;
		if (len >= 7)
			w[5] = (r->w5_hi << 3) | r->w5_lo;
		if (len >= 8)
			w[6] = (r->w6_hi << 1) | r->w6_lo;
		if (len >= 8)
			w[7] = r->w7;
		if (len >= 9)
			w[8] = (r->w8_hi << 4) | r->w8_lo;
		if (len >= 10)
			w[9] = (r->w9_hi << 1) | r->w9_lo;
		if (len >= 10)
			w[10] = r->w10;
		if (len >= 11)
			w[11] = (r->w11_hi << 3) | r->w11_lo;
		if (len >= 11)
			w[12] = r->w12;
		if (len >= 12)
			w[13] = r->w13;
		if (len >= 13)
			w[14] = (r->w14_hi << 2) | r->w14_lo;
		if (len >= 13)
			w[15] = r->w15;
		if (len >= 14)
			w[16] = (r->w16_hi << 3) | r->w16_lo;
		if (len >= 14)
			w[17] = r->w17;
		if (len >= 15)
			w[18] = (r->w18_hi << 3) | r->w18_lo;
		if (len >= 15)
			w[19] = r->w19;
		if (len >= 16)
			w[20] = (r->w20_hi << 3) | r->w20_lo;
		if (len >= 16)
			w[21] = r->w21;
		f[w[0]].mask |= frqt;
		if (w[1])
			f[(w[0] + w[1]) % 1024].mask |= frqt;
		if (w[2])
			f[(w[0] + smod(w[1] - 128 + w[2], 255)) % 1024].mask |= frqt;
		if (w[3])
			f[(w[0] + smod(w[1]       + w[3], 255)) % 1024].mask |= frqt;
		if (w[4])
			f[(w[0] + smod(w[1] - 128 + smod(w[2] - 64 + w[4], 127), 255)) % 1024].mask |= frqt;
		if (w[5])
			f[(w[0] + smod(w[1]       + smod(w[3] - 64 + w[5], 127), 255)) % 1024].mask |= frqt;
		if (w[6])
			f[(w[0] + smod(w[1] - 128 + smod(w[2]      + w[6], 127), 255)) % 1024].mask |= frqt;
		if (w[7])
			f[(w[0] + smod(w[1]       + smod(w[3]      + w[7], 127), 255)) % 1024].mask |= frqt;
		if (w[8])
			f[(w[0] + smod(w[1] - 128 + smod(w[2] - 64 + smod(w[4] - 32 + w[8] , 63), 127), 255)) % 1024].mask |= frqt;
		if (w[9])
			f[(w[0] + smod(w[1]       + smod(w[3] - 64 + smod(w[5] - 32 + w[9] , 63), 127), 255)) % 1024].mask |= frqt;
		if (w[10])
			f[(w[0] + smod(w[1] - 128 + smod(w[2]      + smod(w[6] - 32 + w[10], 63), 127), 255)) % 1024].mask |= frqt;
		if (w[11])
			f[(w[0] + smod(w[1]       + smod(w[3]      + smod(w[7] - 32 + w[11], 63), 127), 255)) % 1024].mask |= frqt;
		if (w[12])
			f[(w[0] + smod(w[1] - 128 + smod(w[2] - 64 + smod(w[4]      + w[12], 63), 127), 255)) % 1024].mask |= frqt;
		if (w[13])
			f[(w[0] + smod(w[1]       + smod(w[3] - 64 + smod(w[5]      + w[13], 63), 127), 255)) % 1024].mask |= frqt;
		if (w[14])
			f[(w[0] + smod(w[1] - 128 + smod(w[2]      + smod(w[6]      + w[14], 63), 127), 255)) % 1024].mask |= frqt;
		if (w[15])
			f[(w[0] + smod(w[1]       + smod(w[3]      + smod(w[7]      + w[15], 63), 127), 255)) % 1024].mask |= frqt;
		if (w[16])
			f[(w[0] + smod(w[1] - 128 + smod(w[2] - 64 + smod(w[4] - 32 + smod(w[8]  - 16 + w[16], 31), 63), 127), 255)) % 1024].mask |= frqt;
		if (w[17])
			f[(w[0] + smod(w[1]       + smod(w[3] - 64 + smod(w[5] - 32 + smod(w[9]  - 16 + w[17], 31), 63), 127), 255)) % 1024].mask |= frqt;
		if (w[18])
			f[(w[0] + smod(w[1] - 128 + smod(w[2]      + smod(w[6] - 32 + smod(w[10] - 16 + w[18], 31), 63), 127), 255)) % 1024].mask |= frqt;
		if (w[19])
			f[(w[0] + smod(w[1]       + smod(w[3]      + smod(w[7] - 32 + smod(w[11] - 16 + w[19], 31), 63), 127), 255)) % 1024].mask |= frqt;
		if (w[20])
			f[(w[0] + smod(w[1] - 128 + smod(w[2] - 64 + smod(w[4]      + smod(w[12] - 16 + w[20], 31), 63), 127), 255)) % 1024].mask |= frqt;
		if (w[21])
			f[(w[0] + smod(w[1]       + smod(w[3] - 64 + smod(w[5]      + smod(w[13] - 16 + w[21], 31), 63), 127), 255)) % 1024].mask |= frqt;

		return 0;
	}
	/* 10..110. */
	if ((cd[0] & 0xce & mask) == 0x8c) {
		/* Range 128 format */
		uint16_t w[29]; /* 1..28 */
		struct gsm48_range_128 *r = (struct gsm48_range_128 *)cd;

		if (len < 3)
			return -EINVAL;
		memset(w, 0, sizeof(w));
		w[0] = (r->orig_arfcn_hi << 9) | (r->orig_arfcn_mid << 1) | r->orig_arfcn_lo;
		w[1] = r->w1;
		if (len >= 4)
			w[2] = r->w2;
		if (len >= 5)
			w[3] = (r->w3_hi << 4) | r->w3_lo;
		if (len >= 6)
			w[4] = (r->w4_hi << 1) | r->w4_lo;
		if (len >= 6)
			w[5] = r->w5;
		if (len >= 7)
			w[6] = (r->w6_hi << 3) | r->w6_lo;
		if (len >= 7)
			w[7] = r->w7;
		if (len >= 8)
			w[8] = r->w8;
		if (len >= 8)
			w[9] = r->w9;
		if (len >= 9)
			w[10] = r->w10;
		if (len >= 9)
			w[11] = r->w11;
		if (len >= 10)
			w[12] = r->w12;
		if (len >= 10)
			w[13] = r->w13;
		if (len >= 11)
			w[14] = r->w14;
		if (len >= 11)
			w[15] = r->w15;
		if (len >= 12)
			w[16] = r->w16;
		if (len >= 12)
			w[17] = r->w17;
		if (len >= 13)
			w[18] = (r->w18_hi << 1) | r->w18_lo;
		if (len >= 13)
			w[19] = r->w19;
		if (len >= 13)
			w[20] = r->w20;
		if (len >= 14)
			w[21] = (r->w21_hi << 2) | r->w21_lo;
		if (len >= 14)
			w[22] = r->w22;
		if (len >= 14)
			w[23] = r->w23;
		if (len >= 15)
			w[24] = r->w24;
		if (len >= 15)
			w[25] = r->w25;
		if (len >= 16)
			w[26] = (r->w26_hi << 1) | r->w26_lo;
		if (len >= 16)
			w[27] = r->w27;
		if (len >= 16)
			w[28] = r->w28;
		f[w[0]].mask |= frqt;
		if (w[1])
			f[(w[0] + w[1]) % 1024].mask |= frqt;
		if (w[2])
			f[(w[0] + smod(w[1] - 64 + w[2], 127)) % 1024].mask |= frqt;
		if (w[3])
			f[(w[0] + smod(w[1]      + w[3], 127)) % 1024].mask |= frqt;
		if (w[4])
			f[(w[0] + smod(w[1] - 64 + smod(w[2] - 32 + w[4], 63), 127)) % 1024].mask |= frqt;
		if (w[5])
			f[(w[0] + smod(w[1]      + smod(w[3] - 32 + w[5], 63), 127)) % 1024].mask |= frqt;
		if (w[6])
			f[(w[0] + smod(w[1] - 64 + smod(w[2]      + w[6], 63), 127)) % 1024].mask |= frqt;
		if (w[7])
			f[(w[0] + smod(w[1]      + smod(w[3]      + w[7], 63), 127)) % 1024].mask |= frqt;
		if (w[8])
			f[(w[0] + smod(w[1] - 64 + smod(w[2] - 32 + smod(w[4] - 16 + w[8] , 31), 63), 127)) % 1024].mask |= frqt;
		if (w[9])
			f[(w[0] + smod(w[1]      + smod(w[3] - 32 + smod(w[5] - 16 + w[9] , 31), 63), 127)) % 1024].mask |= frqt;
		if (w[10])
			f[(w[0] + smod(w[1] - 64 + smod(w[2]      + smod(w[6] - 16 + w[10], 31), 63), 127)) % 1024].mask |= frqt;
		if (w[11])
			f[(w[0] + smod(w[1]      + smod(w[3]      + smod(w[7] - 16 + w[11], 31), 63), 127)) % 1024].mask |= frqt;
		if (w[12])
			f[(w[0] + smod(w[1] - 64 + smod(w[2] - 32 + smod(w[4]      + w[12], 31), 63), 127)) % 1024].mask |= frqt;
		if (w[13])
			f[(w[0] + smod(w[1]      + smod(w[3] - 32 + smod(w[5]      + w[13], 31), 63), 127)) % 1024].mask |= frqt;
		if (w[14])
			f[(w[0] + smod(w[1] - 64 + smod(w[2]      + smod(w[6]      + w[14], 31), 63), 127)) % 1024].mask |= frqt;
		if (w[15])
			f[(w[0] + smod(w[1]      + smod(w[3]      + smod(w[7]      + w[15], 31), 63), 127)) % 1024].mask |= frqt;
		if (w[16])
			f[(w[0] + smod(w[1] - 64 + smod(w[2] - 32 + smod(w[4] - 16 + smod(w[8]  - 8 + w[16], 15), 31), 63), 127)) % 1024].mask |= frqt;
		if (w[17])
			f[(w[0] + smod(w[1]      + smod(w[3] - 32 + smod(w[5] - 16 + smod(w[9]  - 8 + w[17], 15), 31), 63), 127)) % 1024].mask |= frqt;
		if (w[18])
			f[(w[0] + smod(w[1] - 64 + smod(w[2]      + smod(w[6] - 16 + smod(w[10] - 8 + w[18], 15), 31), 63), 127)) % 1024].mask |= frqt;
		if (w[19])
			f[(w[0] + smod(w[1]      + smod(w[3]      + smod(w[7] - 16 + smod(w[11] - 8 + w[19], 15), 31), 63), 127)) % 1024].mask |= frqt;
		if (w[20])
			f[(w[0] + smod(w[1] - 64 + smod(w[2] - 32 + smod(w[4]      + smod(w[12] - 8 + w[20], 15), 31), 63), 127)) % 1024].mask |= frqt;
		if (w[21])
			f[(w[0] + smod(w[1]      + smod(w[3] - 32 + smod(w[5]      + smod(w[13] - 8 + w[21], 15), 31), 63), 127)) % 1024].mask |= frqt;
		if (w[22])
			f[(w[0] + smod(w[1] - 64 + smod(w[2]      + smod(w[6]      + smod(w[14] - 8 + w[22], 15), 31), 63), 127)) % 1024].mask |= frqt;
		if (w[23])
			f[(w[0] + smod(w[1]      + smod(w[3]      + smod(w[7]      + smod(w[15] - 8 + w[23], 15), 31), 63), 127)) % 1024].mask |= frqt;
		if (w[24])
			f[(w[0] + smod(w[1] - 64 + smod(w[2] - 32 + smod(w[4] - 16 + smod(w[8]      + w[24], 15), 31), 63), 127)) % 1024].mask |= frqt;
		if (w[25])
			f[(w[0] + smod(w[1]      + smod(w[3] - 32 + smod(w[5] - 16 + smod(w[9]      + w[25], 15), 31), 63), 127)) % 1024].mask |= frqt;
		if (w[26])
			f[(w[0] + smod(w[1] - 64 + smod(w[2]      + smod(w[6] - 16 + smod(w[10]     + w[26], 15), 31), 63), 127)) % 1024].mask |= frqt;
		if (w[27])
			f[(w[0] + smod(w[1]      + smod(w[3]      + smod(w[7] - 16 + smod(w[11]     + w[27], 15), 31), 63), 127)) % 1024].mask |= frqt;
		if (w[28])
			f[(w[0] + smod(w[1] - 64 + smod(w[2] - 32 + smod(w[4]      + smod(w[12]     + w[28], 15), 31), 63), 127)) % 1024].mask |= frqt;

		return 0;
	}
	/* 10..111. */
	if ((cd[0] & 0xce & mask) == 0x8e) {
		/* Variable bitmap format (can be any length >= 3) */
		uint16_t orig = 0;
		struct gsm48_var_bit *r = (struct gsm48_var_bit *)cd;

		if (len < 3)
			return -EINVAL;
		orig = (r->orig_arfcn_hi << 9) | (r->orig_arfcn_mid << 1) | r->orig_arfcn_lo;
		f[orig].mask |= frqt;
		for (i = 1; 2 + (i >> 3) < len; i++)
			if ((cd[2 + (i >> 3)] & (0x80 >> (i & 7))))
				f[(orig + i) % 1024].mask |= frqt;

		return 0;
	}

	return 0;
}

/*! Decode 3GPP TS 24.008 Mobile Station Classmark 3 (10.5.1.7).
 *  \param[out] classmark3_out user provided memory to store decoded classmark3.
 *  \param[in] classmark3 pointer to memory that contains the raw classmark bits.
 *  \param[in] classmark3_len length in bytes of the memory where classmark3 points to.
 *  \returns 0 on success; negative on error. */
int gsm48_decode_classmark3(struct gsm48_classmark3 *classmark3_out,
			    const uint8_t *classmark3, size_t classmark3_len)
{
	struct bitvec bv;
	uint8_t data[255];
	struct gsm48_classmark3 *cm3 = classmark3_out;

	/* if cm3 gets extended by spec, it will be truncated, but 255 bytes
	 * should be more than enough. */
	if (classmark3_len > sizeof(data))
		classmark3_len = sizeof(data);

	memset(&bv, 0, sizeof(bv));
	memset(data, 0, sizeof(data));
	memset(classmark3_out, 0, sizeof(*classmark3_out));

	memcpy(data, classmark3, classmark3_len);
	bv.data = (uint8_t*) data;
	bv.data_len = sizeof(data);

	/* Parse bit vector, see also: 3GPP TS 24.008, section 10.5.1.7 */
	bitvec_get_uint(&bv, 1);
	cm3->mult_band_supp = bitvec_get_uint(&bv, 3);
	switch (cm3->mult_band_supp) {
	case 0x00:
		cm3->a5_bits = bitvec_get_uint(&bv, 4);
		break;
	case 0x05:
	case 0x06:
		cm3->a5_bits = bitvec_get_uint(&bv, 4);
		cm3->assoc_radio_cap_2 = bitvec_get_uint(&bv, 4);
		cm3->assoc_radio_cap_1 = bitvec_get_uint(&bv, 4);
		break;
	case 0x01:
	case 0x02:
	case 0x04:
		cm3->a5_bits = bitvec_get_uint(&bv, 4);
		bitvec_get_uint(&bv, 4);
		cm3->assoc_radio_cap_1 = bitvec_get_uint(&bv, 4);
		break;
	default:
		return -1;
	}

	cm3->r_support.present = bitvec_get_uint(&bv, 1);
	if (cm3->r_support.present)
		cm3->r_support.r_gsm_assoc_radio_cap = bitvec_get_uint(&bv, 3);

	cm3->hscsd_mult_slot_cap.present = bitvec_get_uint(&bv, 1);
	if (cm3->hscsd_mult_slot_cap.present)
		cm3->hscsd_mult_slot_cap.mslot_class = bitvec_get_uint(&bv, 5);

	cm3->ucs2_treatment = bitvec_get_uint(&bv, 1);
	cm3->extended_meas_cap = bitvec_get_uint(&bv, 1);

	cm3->ms_meas_cap.present = bitvec_get_uint(&bv, 1);
	if (cm3->ms_meas_cap.present) {
		cm3->ms_meas_cap.sms_value = bitvec_get_uint(&bv, 4);
		cm3->ms_meas_cap.sm_value = bitvec_get_uint(&bv, 4);
	}

	cm3->ms_pos_method_cap.present = bitvec_get_uint(&bv, 1);
	if (cm3->ms_pos_method_cap.present)
		cm3->ms_pos_method_cap.method = bitvec_get_uint(&bv, 5);

	cm3->ecsd_multislot_cap.present = bitvec_get_uint(&bv, 1);
	if (cm3->ecsd_multislot_cap.present)
		cm3->ecsd_multislot_cap.mslot_class = bitvec_get_uint(&bv, 5);

	cm3->psk8_struct.present = bitvec_get_uint(&bv, 1);
	if (cm3->psk8_struct.present) {
		cm3->psk8_struct.mod_cap = bitvec_get_uint(&bv, 1);

		cm3->psk8_struct.rf_pwr_cap_1.present = bitvec_get_uint(&bv, 1);
		if (cm3->psk8_struct.rf_pwr_cap_1.present) {
			cm3->psk8_struct.rf_pwr_cap_1.value =
			    bitvec_get_uint(&bv, 2);
		}

		cm3->psk8_struct.rf_pwr_cap_2.present = bitvec_get_uint(&bv, 1);
		if (cm3->psk8_struct.rf_pwr_cap_2.present) {
			cm3->psk8_struct.rf_pwr_cap_2.value =
			    bitvec_get_uint(&bv, 2);
		}
	}

	cm3->gsm_400_bands_supp.present = bitvec_get_uint(&bv, 1);
	if (cm3->gsm_400_bands_supp.present) {
		cm3->gsm_400_bands_supp.value = bitvec_get_uint(&bv, 2);
		if (cm3->gsm_400_bands_supp.value == 0x00)
			return -1;
		cm3->gsm_400_bands_supp.assoc_radio_cap =
		    bitvec_get_uint(&bv, 4);
	}

	cm3->gsm_850_assoc_radio_cap.present = bitvec_get_uint(&bv, 1);
	if (cm3->gsm_850_assoc_radio_cap.present)
		cm3->gsm_850_assoc_radio_cap.value = bitvec_get_uint(&bv, 4);

	cm3->gsm_1900_assoc_radio_cap.present = bitvec_get_uint(&bv, 1);
	if (cm3->gsm_1900_assoc_radio_cap.present)
		cm3->gsm_1900_assoc_radio_cap.value = bitvec_get_uint(&bv, 4);

	cm3->umts_fdd_rat_cap = bitvec_get_uint(&bv, 1);
	cm3->umts_tdd_rat_cap = bitvec_get_uint(&bv, 1);
	cm3->cdma200_rat_cap = bitvec_get_uint(&bv, 1);

	cm3->dtm_gprs_multislot_cap.present = bitvec_get_uint(&bv, 1);
	if (cm3->dtm_gprs_multislot_cap.present) {
		cm3->dtm_gprs_multislot_cap.mslot_class = bitvec_get_uint(&bv, 2);
		cm3->dtm_gprs_multislot_cap.single_slot_dtm =
		    bitvec_get_uint(&bv, 1);
		cm3->dtm_gprs_multislot_cap.dtm_egprs_multislot_cap.present =
		    bitvec_get_uint(&bv, 1);
		if (cm3->dtm_gprs_multislot_cap.dtm_egprs_multislot_cap.present)
			cm3->dtm_gprs_multislot_cap.dtm_egprs_multislot_cap.
			    mslot_class = bitvec_get_uint(&bv, 2);
	}

	/* Release 4 starts here. */
	cm3->single_band_supp.present = bitvec_get_uint(&bv, 1);
	if (cm3->single_band_supp.present)
		cm3->single_band_supp.value = bitvec_get_uint(&bv, 4);

	cm3->gsm_750_assoc_radio_cap.present = bitvec_get_uint(&bv, 1);
	if (cm3->gsm_750_assoc_radio_cap.present)
		cm3->gsm_750_assoc_radio_cap.value = bitvec_get_uint(&bv, 4);

	cm3->umts_1_28_mcps_tdd_rat_cap = bitvec_get_uint(&bv, 1);
	cm3->geran_feature_package = bitvec_get_uint(&bv, 1);

	cm3->extended_dtm_gprs_multislot_cap.present = bitvec_get_uint(&bv, 1);
	if (cm3->extended_dtm_gprs_multislot_cap.present) {
		cm3->extended_dtm_gprs_multislot_cap.mslot_class =
		    bitvec_get_uint(&bv, 2);
		cm3->extended_dtm_gprs_multislot_cap.
		    extended_dtm_egprs_multislot_cap.present =
		    bitvec_get_uint(&bv, 1);
		if (cm3->extended_dtm_gprs_multislot_cap.
		    extended_dtm_egprs_multislot_cap.present)
			cm3->extended_dtm_gprs_multislot_cap.
			    extended_dtm_egprs_multislot_cap.mslot_class =
			    bitvec_get_uint(&bv, 2);
	}

	/* Release 5 starts here */
	cm3->high_multislot_cap.present = bitvec_get_uint(&bv, 1);
	if (cm3->high_multislot_cap.present)
		cm3->high_multislot_cap.value = bitvec_get_uint(&bv, 2);

	/* This used to be the GERAN Iu mode support bit, but the newer spec
	 * releases say that it should not be used (always zero), however
	 * we will just ignore tha state of this bit. */
	bitvec_get_uint(&bv, 1);

	cm3->geran_feature_package_2 = bitvec_get_uint(&bv, 1);
	cm3->gmsk_multislot_power_prof = bitvec_get_uint(&bv, 2);
	cm3->psk8_multislot_power_prof = bitvec_get_uint(&bv, 2);

	/* Release 6 starts here */
	cm3->t_gsm_400_bands_supp.present = bitvec_get_uint(&bv, 1);
	if (cm3->t_gsm_400_bands_supp.present) {
		cm3->t_gsm_400_bands_supp.value = bitvec_get_uint(&bv, 2);
		cm3->t_gsm_400_bands_supp.assoc_radio_cap =
		    bitvec_get_uint(&bv, 4);
	}

	/* This used to be T-GSM 900 associated radio capability, but the
	 * newer spec releases say that this bit should not be used, but if
	 * it is used by some MS anyway we must assume that there is data
	 * we have to override. */
	if (bitvec_get_uint(&bv, 1))
		bitvec_get_uint(&bv, 4);

	cm3->dl_advanced_rx_perf = bitvec_get_uint(&bv, 2);
	cm3->dtm_enhancements_cap = bitvec_get_uint(&bv, 1);

	cm3->dtm_gprs_high_multislot_cap.present = bitvec_get_uint(&bv, 1);
	if (cm3->dtm_gprs_high_multislot_cap.present) {
		cm3->dtm_gprs_high_multislot_cap.mslot_class =
		    bitvec_get_uint(&bv, 3);
		cm3->dtm_gprs_high_multislot_cap.offset_required =
		    bitvec_get_uint(&bv, 1);
		cm3->dtm_gprs_high_multislot_cap.dtm_egprs_high_multislot_cap.
		    present = bitvec_get_uint(&bv, 1);
		if (cm3->dtm_gprs_high_multislot_cap.
		    dtm_egprs_high_multislot_cap.present)
			cm3->dtm_gprs_high_multislot_cap.
			    dtm_egprs_high_multislot_cap.mslot_class =
			    bitvec_get_uint(&bv, 3);
	}

	cm3->repeated_acch_capability = bitvec_get_uint(&bv, 1);

	/* Release 7 starts here */
	cm3->gsm_710_assoc_radio_cap.present = bitvec_get_uint(&bv, 1);
	if (cm3->gsm_710_assoc_radio_cap.present)
		cm3->gsm_710_assoc_radio_cap.value = bitvec_get_uint(&bv, 4);

	cm3->t_gsm_810_assoc_radio_cap.present = bitvec_get_uint(&bv, 1);
	if (cm3->t_gsm_810_assoc_radio_cap.present)
		cm3->t_gsm_810_assoc_radio_cap.value = bitvec_get_uint(&bv, 4);

	cm3->ciphering_mode_setting_cap = bitvec_get_uint(&bv, 1);
	cm3->add_pos_cap = bitvec_get_uint(&bv, 1);

	/* Release 8 starts here */
	cm3->e_utra_fdd_supp = bitvec_get_uint(&bv, 1);
	cm3->e_utra_tdd_supp = bitvec_get_uint(&bv, 1);
	cm3->e_utra_meas_rep_supp = bitvec_get_uint(&bv, 1);
	cm3->prio_resel_supp = bitvec_get_uint(&bv, 1);

	/* Release 9 starts here */
	cm3->utra_csg_cells_rep = bitvec_get_uint(&bv, 1);

	cm3->vamos_level = bitvec_get_uint(&bv, 2);

	/* Release 10 starts here */
	cm3->tighter_capability = bitvec_get_uint(&bv, 2);
	cm3->sel_ciph_dl_sacch = bitvec_get_uint(&bv, 1);

	/* Release 11 starts here */
	cm3->cs_ps_srvcc_geran_utra = bitvec_get_uint(&bv, 2);
	cm3->cs_ps_srvcc_geran_eutra = bitvec_get_uint(&bv, 2);

	cm3->geran_net_sharing = bitvec_get_uint(&bv, 1);
	cm3->e_utra_wb_rsrq_meas_supp = bitvec_get_uint(&bv, 1);

	/* Release 12 starts here */
	cm3->er_band_support = bitvec_get_uint(&bv, 1);
	cm3->utra_mult_band_ind_supp = bitvec_get_uint(&bv, 1);
	cm3->e_utra_mult_band_ind_supp = bitvec_get_uint(&bv, 1);
	cm3->extended_tsc_set_cap_supp = bitvec_get_uint(&bv, 1);

	/* Late addition of a release 11 feature */
	cm3->extended_earfcn_val_range = bitvec_get_uint(&bv, 1);

	return 0;
}
/*! @} */
