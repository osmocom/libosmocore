/*! \file gsm48_ie.h */

#pragma once

#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <errno.h>

#include <osmocom/core/bits.h>
#include <osmocom/core/msgb.h>
#include <osmocom/core/defs.h>
#include <osmocom/gsm/tlv.h>
#include <osmocom/gsm/mncc.h>
#include <osmocom/gsm/protocol/gsm_04_08.h>

/* The following structures are intended as a replacement for
 * legacy struct gsm_mncc_bearer_cap. */

/* Versions of 3GPP TS 24.008 that correspond to the final round
 * of enhancements to GSM define a total of 9 different GSM speech
 * versions - see Table 10.5.103/3GPP TS 24.008.  Therefore,
 * we should support this many speech versions in our decoded
 * BC-IE data structure. */
#define	OSMO_BCAP_MAX_SPEECH_VER	9

struct osmo_bcap_speech {
	bool ctm;
	uint8_t vers[OSMO_BCAP_MAX_SPEECH_VER];
	uint8_t num_vers;
};

struct osmo_bcap_data {
	/* fields from octet 4 */
	ubit_t		compress;
	uint8_t		structure;
	ubit_t		duplex;
	ubit_t		config;
	ubit_t		nirr;
	ubit_t		establish;
	/* fields from octet 5 */
	uint8_t		rate_adaption;
	uint8_t		sig_access;
	/* fields from octet 5a */
	uint8_t		other_itc;
	uint8_t		other_ra;
	/* fields from octet 5b */
	uint8_t		v120_params;
	/* fields from octet 6 */
	uint8_t		uil1p;
	ubit_t		async;
	/* fields from octet 6a */
	ubit_t		stop_bits_ind;
	ubit_t		v110_negot;
	ubit_t		data_bits_ind;
	uint8_t		user_rate;
	/* fields from octet 6b */
	uint8_t		interm_rate;
	ubit_t		nic_tx;
	ubit_t		nic_rx;
	uint8_t		parity;
	/* fields from octet 6c */
	uint8_t		transp;
	uint8_t		modem_type;
	/* fields from octet 6d */
	uint8_t		other_modem_type;
	uint8_t		fnur;
	/* fields from octet 6e */
	ubit_t		accept_tchf144;
	ubit_t		accept_tchf96;
	ubit_t		accept_tchf48;
	uint8_t		max_tch_minus1;
	/* fields from octet 6f */
	uint8_t		uimi;
	uint8_t		waiur;
	/* fields from octet 6g */
	ubit_t		accept_tchf288;
	ubit_t		accept_tchf320;
	ubit_t		accept_tchf432;
	uint8_t		asymmetry;
	/* fields from octet 7 */
	uint8_t		uil2p;
	bool		have_uil2p;
};

struct osmo_bearer_cap {
	uint8_t itc;
	ubit_t tmod;
	ubit_t coding;
	uint8_t rrq;
	union {
		struct osmo_bcap_speech speech;
		struct osmo_bcap_data data;
	};
};

/* decode a 'called/calling/connect party BCD number' as in 10.5.4.7 */
int gsm48_decode_bcd_number(char *output, int output_len,
			    const uint8_t *bcd_lv, int h_len)
	OSMO_DEPRECATED_OUTSIDE("Use gsm48_decode_bcd_number2() for improved bounds checking");
int gsm48_decode_bcd_number2(char *output, size_t output_len,
			     const uint8_t *bcd_lv, size_t input_len,
			     size_t h_len);

/* convert a ASCII phone number to 'called/calling/connect party BCD number' */
int gsm48_encode_bcd_number(uint8_t *bcd_lv, uint8_t max_len,
			    int h_len, const char *input);
/* decode 'bearer capability' */
int gsm48_decode_bearer_cap(struct gsm_mncc_bearer_cap *bcap,
			    const uint8_t *lv)
	OSMO_DEPRECATED("Use osmo_gsm48_decode_bcap() instead");
int osmo_gsm48_decode_bcap(struct osmo_bearer_cap *bc, const uint8_t *ie_val,
			   uint8_t ie_len, bool for_ms);
/* encode 'bearer capability' */
int gsm48_encode_bearer_cap(struct msgb *msg, int lv_only,
			    const struct gsm_mncc_bearer_cap *bcap)
	OSMO_DEPRECATED("Use osmo_gsm48_encode_bcap() instead");
int osmo_gsm48_encode_bcap(struct msgb *msg, bool lv_only,
			   const struct osmo_bearer_cap *bc, bool for_ms);
int osmo_gsm48_bcap_init(struct osmo_bearer_cap *bc, enum gsm48_bcap_itcap itc);
int osmo_gsm48_bcap_apply_ms_rules(struct osmo_bearer_cap *bc);
/* decode 'call control cap' */
int gsm48_decode_cccap(struct gsm_mncc_cccap *ccap, const uint8_t *lv);
/* encode 'call control cap' */
int gsm48_encode_cccap(struct msgb *msg,
			const struct gsm_mncc_cccap *ccap);
/* decode 'called party BCD number' */
int gsm48_decode_called(struct gsm_mncc_number *called,
			 const uint8_t *lv);
/* encode 'called party BCD number' */
int gsm48_encode_called(struct msgb *msg,
			 const struct gsm_mncc_number *called);
/* decode callerid of various IEs */
int gsm48_decode_callerid(struct gsm_mncc_number *callerid,
			 const uint8_t *lv);
/* encode callerid of various IEs */
int gsm48_encode_callerid(struct msgb *msg, int ie, int max_len,
			   const struct gsm_mncc_number *callerid);
/* decode 'cause' */
int gsm48_decode_cause(struct gsm_mncc_cause *cause,
			const uint8_t *lv);
/* encode 'cause' */
int gsm48_encode_cause(struct msgb *msg, int lv_only,
			const struct gsm_mncc_cause *cause);
/* decode 'calling number' */
int gsm48_decode_calling(struct gsm_mncc_number *calling,
			 const uint8_t *lv);
/* encode 'calling number' */
int gsm48_encode_calling(struct msgb *msg, 
			  const struct gsm_mncc_number *calling);
/* decode 'connected number' */
int gsm48_decode_connected(struct gsm_mncc_number *connected,
			 const uint8_t *lv);
/* encode 'connected number' */
int gsm48_encode_connected(struct msgb *msg,
			    const struct gsm_mncc_number *connected);
/* decode 'redirecting number' */
int gsm48_decode_redirecting(struct gsm_mncc_number *redirecting,
			 const uint8_t *lv);
/* encode 'redirecting number' */
int gsm48_encode_redirecting(struct msgb *msg,
			      const struct gsm_mncc_number *redirecting);
/* decode 'facility' */
int gsm48_decode_facility(struct gsm_mncc_facility *facility,
			   const uint8_t *lv);
/* encode 'facility' */
int gsm48_encode_facility(struct msgb *msg, int lv_only,
			   const struct gsm_mncc_facility *facility);
/* decode 'notify' */
int gsm48_decode_notify(int *notify, const uint8_t *v);
/* encode 'notify' */
int gsm48_encode_notify(struct msgb *msg, int notify);
/* decode 'signal' */
int gsm48_decode_signal(int *signal, const uint8_t *v);
/* encode 'signal' */
int gsm48_encode_signal(struct msgb *msg, int signal);
/* decode 'keypad' */
int gsm48_decode_keypad(int *keypad, const uint8_t *lv);
/* encode 'keypad' */
int gsm48_encode_keypad(struct msgb *msg, int keypad);
/* decode 'progress' */
int gsm48_decode_progress(struct gsm_mncc_progress *progress,
			   const uint8_t *lv);
/* encode 'progress' */
int gsm48_encode_progress(struct msgb *msg, int lv_only,
			   const struct gsm_mncc_progress *p);
/* decode 'user-user' */
int gsm48_decode_useruser(struct gsm_mncc_useruser *uu,
			   const uint8_t *lv);
/* encode 'useruser' */
int gsm48_encode_useruser(struct msgb *msg, int lv_only,
			   const struct gsm_mncc_useruser *uu);
/* decode 'ss version' */
int gsm48_decode_ssversion(struct gsm_mncc_ssversion *ssv,
			    const uint8_t *lv);
/* encode 'ss version' */
int gsm48_encode_ssversion(struct msgb *msg,
			   const struct gsm_mncc_ssversion *ssv);
/* decode 'more data' does not require a function, because it has no value */
/* encode 'more data' */
int gsm48_encode_more(struct msgb *msg);

/* structure of one frequency */
struct gsm_sysinfo_freq {
	/* if the frequency included in the sysinfo */
	uint8_t	mask;
};

/* decode "Cell Channel Description" (10.5.2.1b) and other frequency lists */
int gsm48_decode_freq_list(struct gsm_sysinfo_freq *f,
			   const uint8_t *cd, uint8_t len,
			   uint8_t mask, uint8_t frqt);

/* decode "CSN.1 encoded Classmark 3" (10.5.1.7) */
int gsm48_decode_classmark3(struct gsm48_classmark3 *classmark3_out,
			    const uint8_t *classmark3, size_t classmark3_len);
