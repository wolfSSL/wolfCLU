/* clu_config.c
 *
 * Copyright (C) 2006-2025 wolfSSL Inc.
 *
 * This file is part of wolfSSL.
 *
 * wolfSSL is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation; either version 3 of the License, or
 * (at your option) any later version.
 *
 * wolfSSL is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA 02110-1335, USA
 */

#include <wolfclu/clu_header_main.h>
#include <wolfclu/clu_log.h>
#include <wolfclu/clu_error_codes.h>
#include <wolfclu/x509/clu_parse.h>
#include <wolfclu/x509/clu_x509_sign.h>

#ifndef WOLFCLU_NO_FILESYSTEM

/* return WOLFCLU_SUCCESS on success */
static int wolfCLU_setAttributes(WOLFSSL_X509* x509, WOLFSSL_CONF* conf,
            char* sect)
{
    const char* current;
    int currentSz;

    current = wolfSSL_NCONF_get_string(conf, sect, "challengePassword");
    if (current != NULL) {
        currentSz = (int)XSTRLEN(current);
        wolfSSL_X509_REQ_add1_attr_by_NID(x509, NID_pkcs9_challengePassword,
                MBSTRING_ASC, (const unsigned char*)current, currentSz);
    }

    current = wolfSSL_NCONF_get_string(conf, sect, "unstructuredName");
    if (current != NULL) {
        currentSz = (int)XSTRLEN(current);
        wolfSSL_X509_REQ_add1_attr_by_NID(x509, NID_pkcs9_unstructuredName,
                MBSTRING_ASC, (const unsigned char*)current, currentSz);
    }

    return WOLFCLU_SUCCESS;
}


#ifdef WOLFSSL_CERT_EXT
WOLFSSL_ASN1_OBJECT* wolfCLU_extenstionGetObjectNID(WOLFSSL_X509_EXTENSION *ext, int nid, int crit) {
    WOLFSSL_ASN1_OBJECT *obj;
    if (ext == NULL)
        return NULL;

    wolfSSL_X509_EXTENSION_set_critical(ext, crit);
    obj = wolfSSL_OBJ_nid2obj(nid);
    if (wolfSSL_X509_EXTENSION_set_object(ext, obj) != WOLFSSL_SUCCESS) {
        wolfSSL_X509_EXTENSION_free(ext);
        wolfSSL_ASN1_OBJECT_free(obj);
        return NULL;
    }
    wolfSSL_ASN1_OBJECT_free(obj);

    obj = wolfSSL_X509_EXTENSION_get_object(ext);
    if (obj == NULL) {
        wolfSSL_X509_EXTENSION_free(ext);
        return NULL;
    }

    return obj;
}

static WOLFSSL_X509_EXTENSION* wolfCLU_parseBasicConstraint(char* in, int crit)
{
    int   idx = 0; /* offset into string */
    char* word, *end, *str = in;
    char* deli = (char*)":";
    WOLFSSL_X509_EXTENSION *ext;
    WOLFSSL_ASN1_OBJECT *obj;

    if (str == NULL) {
        return NULL;
    }

    /* if critical key word was found, then advance string pointer past
     * 'critical,' */
    if (crit) {
        int inSz = (int)XSTRLEN(in);

        for (idx = 0; idx < inSz; idx++) {
            if (str[idx] == ',') break;
        }

        if (idx + 1 >= inSz) {
            WOLFCLU_LOG(WOLFCLU_E0, "bad basic constraint string in conf file");
            return NULL;
        }

        /* advance past any white spaces */
        for (idx = idx + 1; idx < inSz; idx++) {
            if (str[idx] != ' ') break;
        }
    }

    ext = wolfSSL_X509_EXTENSION_new();
    obj = wolfCLU_extenstionGetObjectNID(ext, NID_basic_constraints, crit);
    if (obj == NULL) {
        return NULL;
    }


    for (word = XSTRTOK(str + idx, deli, &end); word != NULL;
            word = XSTRTOK(NULL, deli, &end)) {
        if (word != NULL && XSTRCMP(word, "CA") == 0) {
            word = XSTRTOK(NULL, deli, &end);
            if (word != NULL) {
                int z, wordSz;

                wordSz = (int)XSTRLEN(word);
                for (z = 0; z < wordSz; z++)
                    word[z] = toupper(word[z]);
                if (XSTRCMP(word, "TRUE") == 0) {
                    obj->ca = 1;
                }
            }
        }

        if (word != NULL && XSTRCMP(word, "pathlen") == 0) {
            word = XSTRTOK(NULL, deli, &end);
            if (word != NULL) {
                if (obj->pathlen != NULL)
                    wolfSSL_ASN1_INTEGER_free(obj->pathlen);
                obj->pathlen = wolfSSL_ASN1_INTEGER_new();
                wolfSSL_ASN1_INTEGER_set(obj->pathlen, XATOI(word));
            }
        }
    }

    return ext;
}


static WOLFSSL_X509_EXTENSION* wolfCLU_parseSubjectKeyID(char* str, int crit,
        WOLFSSL_X509* x509)
{
    Cert cert; /* temporary to use existing subject key id api */
    WOLFSSL_X509_EXTENSION *ext = NULL;
    WOLFSSL_EVP_PKEY *pkey = NULL;
    char* word, *end;
    char* deli = (char*)",";

    if (x509 == NULL || str == NULL)
        return NULL;

    for (word = XSTRTOK(str, deli, &end); word != NULL;
            word = XSTRTOK(NULL, deli, &end)) {

        if (XSTRNCMP(word, "hash", XSTRLEN(word)) == 0) {
            WOLFSSL_ASN1_STRING *data;
            int  keyType;
            void *key = NULL;

            XMEMSET(&cert, 0, sizeof(Cert));
            keyType = wolfSSL_X509_get_pubkey_type(x509);

            pkey = wolfSSL_X509_get_pubkey(x509);
            if (pkey == NULL) {
                wolfCLU_LogError("no public key set to hash for subject key id");
                return NULL;
            }

            switch (keyType) {
                case RSAk:
                    key = pkey->rsa->internal;
                    keyType = RSA_TYPE;
                    break;

                case ECDSAk:
                    key = pkey->ecc->internal;
                    keyType = ECC_TYPE;
                    break;

                default:
                    wolfCLU_LogError("key type not yet supported");
            }

            if (wc_SetSubjectKeyIdFromPublicKey_ex(&cert, keyType, key) < 0) {
                wolfCLU_LogError("error hashing public key");
            }
            else {
                data = wolfSSL_ASN1_STRING_new();
                if (data != NULL) {
                    if (wolfSSL_ASN1_STRING_set(data, cert.skid, cert.skidSz)
                            != WOLFSSL_SUCCESS) {
                        wolfCLU_LogError("error setting the skid");
                    }
                    else {
                        ext = wolfSSL_X509V3_EXT_i2d(NID_subject_key_identifier,
                                crit, data);
                    }
                    wolfSSL_ASN1_STRING_free(data);
                }
            }
	    wolfSSL_EVP_PKEY_free(pkey);
        }
    }

    return ext;
}


static WOLFSSL_X509_EXTENSION* wolfCLU_parseKeyUsage(char* str, int crit,
        WOLFSSL_X509* x509)
{
    WOLFSSL_ASN1_STRING *data;
    WOLFSSL_X509_EXTENSION *ext = NULL;
    char* word, *end;
    char* deli = (char*)",";
    word16 keyUseFlag = 0;

    if (x509 == NULL || str == NULL)
        return NULL;

    for (word = XSTRTOK(str, deli, &end); word != NULL;
            word = XSTRTOK(NULL, deli, &end)) {

        /* remove empty spaces at beginning of word */
        int mxSz = (int)XSTRLEN(word);
        while (word[0] == ' ' && mxSz > 0) {
            word++;
            mxSz--;
        }

        if (XSTRCMP(word, "digitalSignature") == 0) {
            keyUseFlag |= KEYUSE_DIGITAL_SIG;
        }

        if (XSTRCMP(word, "nonRepudiation") == 0 ||
                XSTRCMP(word, "contentCommitment") == 0) {
            keyUseFlag |= KEYUSE_CONTENT_COMMIT;
        }

        if (XSTRCMP(word, "keyEncipherment") == 0) {
            keyUseFlag |= KEYUSE_KEY_ENCIPHER;
        }

        if (XSTRCMP(word, "dataEncipherment") == 0) {
            keyUseFlag |= KEYUSE_DATA_ENCIPHER;
        }

        if (XSTRCMP(word, "keyAgreement") == 0) {
            keyUseFlag |= KEYUSE_KEY_AGREE;
        }

        if (XSTRCMP(word, "keyCertSign") == 0) {
            keyUseFlag |= KEYUSE_KEY_CERT_SIGN;
        }

        if (XSTRCMP(word, "cRLSign") == 0) {
            keyUseFlag |= KEYUSE_CRL_SIGN;
        }

        if (XSTRCMP(word, "encipherOnly") == 0) {
            keyUseFlag |= KEYUSE_ENCIPHER_ONLY;
        }

        if (XSTRCMP(word, "decipherOnly") == 0) {
            keyUseFlag |= KEYUSE_DECIPHER_ONLY;
        }
    }

    data = wolfSSL_ASN1_STRING_new();
    if (data != NULL) {
        if (wolfSSL_ASN1_STRING_set(data, (byte*)&keyUseFlag, sizeof(word16))
                        != WOLFSSL_SUCCESS) {
            wolfCLU_LogError("error setting the key use");
        }
        else {
            ext = wolfSSL_X509V3_EXT_i2d(NID_key_usage, crit, data);
        }
        wolfSSL_ASN1_STRING_free(data);
    }
    return ext;
}


/* return WOLFCLU_SUCCESS on success */
static int wolfCLU_parseExtension(WOLFSSL_X509* x509, char* str, int nid,
        int* idx)
{
    WOLFSSL_X509_EXTENSION *ext = NULL;
    int   ret, crit = 0;

    if (XSTRSTR(str, "critical") != NULL) {
        crit = 1;
    }
    switch (nid) {
        case NID_basic_constraints:
            ext = wolfCLU_parseBasicConstraint(str, crit);
            break;
        case NID_subject_key_identifier:
            ext = wolfCLU_parseSubjectKeyID(str, crit, x509);
            break;
        case NID_authority_key_identifier:
            /* @TODO */
            break;
        case NID_key_usage:
            ext = wolfCLU_parseKeyUsage(str, crit, x509);
            break;

        default:
            WOLFCLU_LOG(WOLFCLU_L0, "unknown / supported nid %d value for extension",
                    nid);
    }

    if (ext != NULL) {
        ret = wolfSSL_X509_add_ext(x509, ext, -1);
        if (ret != WOLFSSL_SUCCESS) {
            wolfCLU_LogError("error %d adding extension", ret);
        }
        *idx = *idx + 1;
        wolfSSL_X509_EXTENSION_free(ext);
    }
    return WOLFCLU_SUCCESS;
}


/* add a single alt name of type 'name' ("IP", "DNS", "URI", "RID" or "email")
 * with value 'value' to x509, shared by the config and -addext paths.
 * return WOLFCLU_SUCCESS on success */
#ifdef WOLFSSL_ALT_NAMES
static int wolfCLU_addAltName(WOLFSSL_X509* x509, const char* name,
        const char* value)
{
    int ret = WOLFCLU_SUCCESS;
    WOLFSSL_ASN1_STRING *ipStr  = NULL;
    WOLFSSL_ASN1_OBJECT *ridObj = NULL;
    char  *token, *ptr, *s      = NULL;
    int   sSz  = 0;
    int   type = 0;
    byte oid[ASN1_OID_DOTTED_MAX_SZ];
    word32 oidSz = ASN1_OID_DOTTED_MAX_SZ;
    word32 decodedCount = 0;
    word16 decoded[ASN1_OID_DOTTED_MAX_SZ];

    if (XSTRNCMP(name, "IP", 2) == 0) {
        ipStr = wolfSSL_a2i_IPADDRESS(value);

        if (ipStr != NULL) {
            s   = (char*)wolfSSL_ASN1_STRING_data(ipStr);
            sSz = wolfSSL_ASN1_STRING_length(ipStr);
            type = ASN_IP_TYPE;

        }
        else {
            wolfCLU_LogError("bad IP found %s", value);
            return WOLFCLU_FATAL_ERROR;
        }

    }

    else if (XSTRNCMP(name, "DNS", 3) == 0) {
        type = ASN_DNS_TYPE;
        s = (char*)value;
        sSz = (int)XSTRLEN(value);
    }

    else if (XSTRNCMP(name, "URI", 3) == 0) {
        type = ASN_URI_TYPE;
        s = (char*)value;
        sSz = (int)XSTRLEN(value);
    }

    else if (XSTRNCMP(name, "RID", 3) == 0) {
        if ((ridObj = wolfSSL_OBJ_txt2obj(value, 0)) == NULL) {
    #if defined(HAVE_OID_ENCODING) && !defined(NO_WC_ENCODE_OBJECT_ID)
            /* If RID value is not named OID, manually encode
             * dotted OID into byte array. Tokenize a copy so the
             * original value stays intact for error messages. */
            int   ridLen = (int)XSTRLEN(value);
            char* ridDup = (char*)XMALLOC(ridLen + 1, NULL,
                    DYNAMIC_TYPE_TMP_BUFFER);
            if (ridDup == NULL) {
                wolfCLU_LogError("Failed to allocate memory for RID");
                return MEMORY_E;
            }
            XMEMCPY(ridDup, value, ridLen + 1);

            token = XSTRTOK(ridDup, ".", &ptr);

            while (token != NULL) {
                char* digit;
                int n;

                if (decodedCount >= ASN1_OID_DOTTED_MAX_SZ) {
                    wolfCLU_LogError("RID has too many components "
                            "(max %d): %s",
                            ASN1_OID_DOTTED_MAX_SZ, value);
                    ret = WOLFCLU_FATAL_ERROR;
                    break;
                }
                /* require decimal-digits-only token so that things
                 * like "1a" or "abc" are rejected instead of being
                 * silently coerced by XATOI */
                for (digit = token; *digit != '\0'; digit++) {
                    if (*digit < '0' || *digit > '9') {
                        wolfCLU_LogError("Non-numeric RID "
                                "component '%s' in: %s", token,
                                value);
                        ret = WOLFCLU_FATAL_ERROR;
                        break;
                    }
                }
                if (ret != WOLFCLU_SUCCESS) {
                    break;
                }
                n = XATOI(token);
                if (n < 0 || n > 0xFFFF) {
                    wolfCLU_LogError("RID component out of range "
                            "[0, 65535]: %s", token);
                    ret = WOLFCLU_FATAL_ERROR;
                    break;
                }
                decoded[decodedCount] = (word16)n;
                decodedCount++;
                token = XSTRTOK(NULL, ".", &ptr);
            }

            XFREE(ridDup, NULL, DYNAMIC_TYPE_TMP_BUFFER);

            if (ret != WOLFCLU_SUCCESS) {
                return ret;
            }

            if (wc_EncodeObjectId(decoded, decodedCount, oid, &oidSz)
                    == 0) {
                s   = (char*)oid;
                sSz = (int)oidSz;
            }
            else {
                wolfCLU_LogError("bad RID found %s", value);
                return WOLFCLU_FATAL_ERROR;
            }
    #else
            (void)token;
            (void)ptr;
            (void)decoded;
            (void)decodedCount;
            (void)oid;
            (void)oidSz;

            wolfCLU_LogError("Couldn't encode RID. OID encoding is not"
                    " compiled in");
            return WOLFCLU_FATAL_ERROR;

    #endif
        }
        else {
            s   = (char*)wolfSSL_OBJ_get0_data(ridObj);
            sSz = (int)wolfSSL_OBJ_length(ridObj);
        }


        type = ASN_RID_TYPE;
    }

    else if (XSTRNCMP(name, "email", 5) == 0) {
        type = ASN_RFC822_TYPE;
        s = (char*)value;
        sSz = (int)XSTRLEN(value);
    }

    else {
        wolfCLU_LogError("unsupported alt name type %s", name);
        return WOLFCLU_FATAL_ERROR;
    }

    if (wolfSSL_X509_add_altname_ex(x509, s, sSz, type)
            != WOLFSSL_SUCCESS) {
        wolfCLU_LogError("error adding alt name %s", value);
        ret = WOLFCLU_FATAL_ERROR;
    }

    if (ipStr != NULL)
        wolfSSL_ASN1_STRING_free(ipStr);

    if (ridObj != NULL)
        wolfSSL_ASN1_OBJECT_free(ridObj);

    return ret;
}
#endif /* WOLFSSL_ALT_NAMES */


/* return WOLFCLU_SUCCESS on success, searches for IP's and DNS's */
static int wolfCLU_setAltNames(WOLFSSL_X509* x509, WOLFSSL_CONF* conf,
            char* sect)
{
    WOLFSSL_STACK *altNames;
    int i, ret = WOLFCLU_SUCCESS;

    if (sect == NULL) {
        return WOLFCLU_SUCCESS; /* none set */
    }

#ifndef WOLFSSL_ALT_NAMES
    (void)x509;
    (void)altNames;
    (void)i;
    WOLFCLU_LOG(WOLFCLU_L0, "Skipping alt names, recompile wolfSSL with WOLFSSL_ALT_NAMES...");
#else
    altNames = wolfSSL_NCONF_get_section(conf, sect);
    if (altNames != NULL) {
        int total;

        total = wolfSSL_sk_CONF_VALUE_num(altNames);
        for (i = 0; i < total; i++) {
            WOLFSSL_CONF_VALUE *c;

            c = wolfSSL_sk_CONF_VALUE_value(altNames, i);
            if (c == NULL) {
                WOLFCLU_LOG(WOLFCLU_L0, "Unexpected null value found in alt "
                        "names stack");
                ret = WOLFCLU_FATAL_ERROR;
                break;
            }

            ret = wolfCLU_addAltName(x509, c->name, c->value);
            if (ret != WOLFCLU_SUCCESS) {
                break;
            }
        }
    }
#endif

    return ret;
}


#ifdef WOLFSSL_ALT_NAMES
/* Apply an inline subjectAltName list to x509, e.g.
 * "DNS:example.com,IP:10.0.0.1". Leading whitespace per entry is skipped.
 * Buffer is tokenized in place, so callers pass a writable string. Returns
 * WOLFCLU_SUCCESS, or WOLFCLU_FATAL_ERROR on a malformed entry so a bad SAN is
 * never silently ignored. */
static int wolfCLU_setInlineAltNames(WOLFSSL_X509* x509, char* val)
{
    int ret = WOLFCLU_SUCCESS;
    char* token;
    char* ptr = NULL;

    if (x509 == NULL || val == NULL) {
        return WOLFCLU_FATAL_ERROR;
    }

    token = XSTRTOK(val, ",", &ptr);
    while (token != NULL) {
        char* colon;
        char* value;
        size_t len;

        /* trim whitespace around entries and trailing whitespace */
        while (*token == ' ' || *token == '\t' || *token == '\r' || *token == '\n') {
            token++;
        }
        len = XSTRLEN(token);
        while (len > 0 && (token[len - 1] == ' ' || token[len - 1] == '\t' ||
                           token[len - 1] == '\r' || token[len - 1] == '\n')) {
            token[--len] = '\0';
        }
        colon = XSTRSTR(token, ":");
        if (colon == NULL) {
            wolfCLU_LogError("bad subjectAltName entry \"%s\", expected "
                    "TYPE:value", token);
            ret = WOLFCLU_FATAL_ERROR;
            break;
        }
        *colon = '\0';
        /* The trailing-whitespace trim above already NUL-terminated the token
         * at the correct boundary, so value needs no second trailing trim. */
        /* drop whitespace between the colon and the value */
        value = colon + 1;
        while (*value == ' ' || *value == '\t' || *value == '\r' || *value == '\n') {
            value++;
        }

        /* Check for empty type or value after trimming */
        if (XSTRLEN(token) == 0) {
            wolfCLU_LogError("bad subjectAltName entry: empty type prefix");
            ret = WOLFCLU_FATAL_ERROR;
            break;
        }
        if (XSTRLEN(value) == 0) {
            wolfCLU_LogError("bad subjectAltName entry: empty value for type \"%s\"", token);
            ret = WOLFCLU_FATAL_ERROR;
            break;
        }

        ret = wolfCLU_addAltName(x509, token, value);
        if (ret != WOLFCLU_SUCCESS) {
            break;
        }
        token = XSTRTOK(NULL, ",", &ptr);
    }
    return ret;
}
#endif /* WOLFSSL_ALT_NAMES */


/* return WOLFCLU_SUCCESS on success */
int wolfCLU_setExtensions(WOLFSSL_X509* x509, WOLFSSL_CONF* conf, char* sect)
{
    char *current;
    int  idx = 1;
    int  ret = WOLFCLU_SUCCESS;

    if (sect == NULL) {
        return WOLFCLU_SUCCESS; /* none set */
    }

    current = wolfSSL_NCONF_get_string(conf, sect, "basicConstraints");
    if (current != NULL) {
        wolfCLU_parseExtension(x509, current, NID_basic_constraints, &idx);
    }

    current = wolfSSL_NCONF_get_string(conf, sect, "subjectKeyIdentifier");
    if (current != NULL) {
        wolfCLU_parseExtension(x509, current, NID_subject_key_identifier, &idx);
    }

    current = wolfSSL_NCONF_get_string(conf, sect, "authorityKeyIdentifier");
    if (current != NULL) {
        wolfCLU_parseExtension(x509, current, NID_authority_key_identifier,
                &idx);
    }

    current = wolfSSL_NCONF_get_string(conf, sect, "keyUsage");
    if (current != NULL) {
        wolfCLU_parseExtension(x509, current, NID_key_usage, &idx);
    }

    current = wolfSSL_NCONF_get_string(conf, sect, "subjectAltName");
    if (current != NULL) {
        if (current[0] == '@') {
            ret = wolfCLU_setAltNames(x509, conf, current + 1);
        }
        else {
            /* Accept inline form for config compatibility. */
#ifndef WOLFSSL_ALT_NAMES
            /* Intentional: mirror the pre-existing silent-skip behaviour of
             * the @section form (wolfCLU_setAltNames is also a no-op when
             * WOLFSSL_ALT_NAMES is not defined).  We log the skip but do NOT
             * promote ret to WOLFCLU_FATAL_ERROR so that a config containing
             * a subjectAltName line is still usable in builds where alt-name
             * support was compiled out. */
            WOLFCLU_LOG(WOLFCLU_L0, "Skipping alt names, recompile wolfSSL "
                    "with WOLFSSL_ALT_NAMES...");
#else
            {
                int   len = (int)XSTRLEN(current);
                char* dup = (char*)XMALLOC(len + 1, NULL,
                        DYNAMIC_TYPE_TMP_BUFFER);

                if (dup == NULL) {
                    wolfCLU_LogError("out of memory duplicating "
                            "subjectAltName value");
                    ret = WOLFCLU_FATAL_ERROR;
                }
                else {
                    XMEMCPY(dup, current, len + 1);
                    ret = wolfCLU_setInlineAltNames(x509, dup);
                    XFREE(dup, NULL, DYNAMIC_TYPE_TMP_BUFFER);
                }
            }
#endif
        }
    }
    return ret;
}


/* parse a command line "-addext name=value" and apply it to x509. Currently
 * supports "subjectAltName=TYPE:val[,TYPE:val...]".
 * return WOLFCLU_SUCCESS on success */
int wolfCLU_parseAddExt(WOLFSSL_X509* x509, char* addExt)
{
    char* dup;
    char* val;
    int   len;
    int   ret = WOLFCLU_SUCCESS;

    if (x509 == NULL || addExt == NULL) {
        return BAD_FUNC_ARG;
    }

    /* work on a writable copy so the original argv string is untouched */
    len = (int)XSTRLEN(addExt);
    dup = (char*)XMALLOC(len + 1, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    if (dup == NULL) {
        return MEMORY_E;
    }
    XMEMCPY(dup, addExt, len + 1);

    /* split "name=value" on the first '=' */
    val = XSTRSTR(dup, "=");
    if (val == NULL) {
        wolfCLU_LogError("-addext expects \"name=value\", got %s", addExt);
        XFREE(dup, NULL, DYNAMIC_TYPE_TMP_BUFFER);
        return WOLFCLU_FATAL_ERROR;
    }
    *val = '\0';
    val++;

    if (XSTRCMP(dup, "subjectAltName") == 0) {
#ifndef WOLFSSL_ALT_NAMES
        (void)val;
        WOLFCLU_LOG(WOLFCLU_L0, "Skipping alt names, recompile wolfSSL with WOLFSSL_ALT_NAMES...");
#else
        /* value is a comma separated list of TYPE:value pairs */
        ret = wolfCLU_setInlineAltNames(x509, val);
#endif
    }
    else {
        wolfCLU_LogError("unsupported -addext extension \"%s\"", dup);
        ret = WOLFCLU_FATAL_ERROR;
    }

    XFREE(dup, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return ret;
}
#else
int wolfCLU_setExtensions(WOLFSSL_X509* x509, WOLFSSL_CONF* conf, char* sect)
{
    (void)x509;
    (void)conf;

    /* No extension section requested, so not having WOLFSSL_CERT_EXT
     * can be ignored. (Coupled with `ret = ` in wolfCLU_readConfig) */
    if (sect == NULL) {
        return WOLFCLU_SUCCESS;
    }

    /* If not compiled with WOLFSSL_CERT_EXT, fail so certs can be built as
     * intended by user. */
    wolfCLU_LogError("wolfSSL not compiled with cert extensions "
            "(WOLFSSL_CERT_EXT); cannot apply requested x509_extensions "
            "section \"%s\"", sect);
    return NOT_COMPILED_IN;
}

int wolfCLU_parseAddExt(WOLFSSL_X509* x509, char* addExt)
{
    (void)x509;
    (void)addExt;

    wolfCLU_LogError("wolfSSL not compiled with cert extensions");
    return NOT_COMPILED_IN;
}
#endif /* WOLFSSL_CERT_EXT */


#define MAX_DIST_NAME 80
#define DEFAULT_STR_SZ 9
#define MIN_MAX_STR_SZ 5

static int CheckDisName(WOLFSSL_CONF* conf, char* sect, WOLFSSL_X509_NAME* name,
        const char* str, int nid, int strType, int noPrompt)
{
    int  ret = WOLFCLU_SUCCESS;
    long mn = 0;
    long mx = 0;
    FILE *fout = stdout;
    FILE *fin = stdin; /* defaulting to stdin but using a fd variable to make it
                        * easy for expanding to other inputs */
    char* curnt = NULL;
    char* deflt = NULL;
    char   *in = NULL;
    size_t  inSz;
    int     lineRet;

    char* deflt_str = NULL;
    char* mn_str = NULL;
    char* mx_str = NULL;

    if (noPrompt) {
        curnt = wolfSSL_NCONF_get_string(conf, sect, str);
        if (curnt != NULL) {
            wolfCLU_AddNameEntry(name, strType, nid, curnt);
        }
        return ret;
    }

    inSz = (int)XSTRLEN(str);
    deflt_str = (char*)XMALLOC(inSz + DEFAULT_STR_SZ, NULL,
            DYNAMIC_TYPE_TMP_BUFFER);
    if (deflt_str == NULL) {
        ret = WOLFCLU_FATAL_ERROR;
    }
    else {
        XMEMSET(deflt_str, 0, inSz + DEFAULT_STR_SZ);
        XSTRNCPY(deflt_str, str, inSz);
        XSTRNCAT(deflt_str, "_default", inSz + DEFAULT_STR_SZ);
    }

    mn_str = (char*)XMALLOC(inSz + MIN_MAX_STR_SZ, NULL,
            DYNAMIC_TYPE_TMP_BUFFER);
    if (mn_str == NULL) {
        ret = WOLFCLU_FATAL_ERROR;
    }
    else {
        XMEMSET(mn_str, 0, inSz + MIN_MAX_STR_SZ);
        XSTRNCPY(mn_str, str, inSz);
        XSTRNCAT(mn_str, "_min", inSz + MIN_MAX_STR_SZ);
    }

    mx_str = (char*)XMALLOC(inSz + MIN_MAX_STR_SZ, NULL,
            DYNAMIC_TYPE_TMP_BUFFER);
    if (mx_str == NULL) {
        ret = WOLFCLU_FATAL_ERROR;
    }
    else {
        XMEMSET(mx_str, 0, inSz + MIN_MAX_STR_SZ);
        XSTRNCPY(mx_str, str, inSz);
        XSTRNCAT(mx_str, "_max", inSz + MIN_MAX_STR_SZ);
    }

    if (ret == WOLFCLU_SUCCESS) {
        curnt = wolfSSL_NCONF_get_string(conf, sect, str);
        if (curnt != NULL) {
            deflt = wolfSSL_NCONF_get_string(conf, sect, deflt_str);
            fprintf(fout, "%s [%s] : ", curnt, (deflt)?deflt:"");

            lineRet = wolfCLU_getline(&in, &inSz, fin);
            if (lineRet == WOLFCLU_FATAL_ERROR) {
                ret = WOLFCLU_FATAL_ERROR;
            }
            else {
                if (lineRet > 0) {
                    deflt = in;
                }

                if (deflt && XSTRCMP(deflt, ".") != 0) {
                    if (wolfSSL_NCONF_get_number(conf, sect, mx_str, &mx) ==
                            WOLFSSL_SUCCESS && (long)XSTRLEN(deflt) > mx) {
                        WOLFCLU_LOG(WOLFCLU_E0,
                                "Name %s is larger than max %ld", deflt, mx);
                        ret = WOLFCLU_FATAL_ERROR;
                    }

                    if (wolfSSL_NCONF_get_number(conf, sect, mn_str, &mn) ==
                            WOLFSSL_SUCCESS && (long)XSTRLEN(deflt) < mn) {
                        WOLFCLU_LOG(WOLFCLU_E0,
                                "Name %s is smaller than min %ld", deflt, mn);
                        ret = WOLFCLU_FATAL_ERROR;
                    }

                    if (ret == WOLFCLU_SUCCESS) {
                        wolfCLU_AddNameEntry(name, strType, nid, deflt);
                    }
                }
            }
            XFREE(in, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER); in = NULL;
        }
    }

    XFREE(deflt_str, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(mn_str, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    XFREE(mx_str, NULL, DYNAMIC_TYPE_TMP_BUFFER);
    return ret;
}

/* extracts the distinguished names from the conf file and puts them into
 * the x509
 * returns WOLFCLU_SUCCESS on success */
static int wolfCLU_setDisNames(WOLFSSL_X509* x509, WOLFSSL_CONF* conf,
        char* sect, int noPrompt)
{
    int  i;
    int ret = WOLFCLU_SUCCESS;
    char buf[MAX_DIST_NAME];
    WOLFSSL_X509_NAME *name;
    FILE *fout = stdout;

    if (sect == NULL) {
        return WOLFCLU_SUCCESS; /* none set */
    }

    name = wolfSSL_X509_NAME_new();
    if (name == NULL) {
        return WOLFCLU_FATAL_ERROR;
    }

    fprintf(fout, "Enter '.' will result in the field being "
            "skipped.\nExamples of inputs are provided as [*]\n");

    ret = CheckDisName(conf, sect, name, "countryName", NID_countryName,
            CTC_PRINTABLE, noPrompt);
    if (ret == WOLFCLU_SUCCESS) {
        ret = CheckDisName(conf, sect, name, "stateOrProvinceName",
                NID_stateOrProvinceName, CTC_UTF8, noPrompt);
    }

    if (ret == WOLFCLU_SUCCESS) {
        ret = CheckDisName(conf, sect, name, "localityName", NID_localityName,
                CTC_UTF8, noPrompt);
    }


    /* check for additional organization names, keep going while successfully
     * finding an entry */
    if (ret == WOLFCLU_SUCCESS) {
        ret = CheckDisName(conf, sect, name, "organizationName",
                NID_organizationName, CTC_UTF8, noPrompt);
    }

    if (ret == WOLFCLU_SUCCESS) {
        for (i = 0; i < 10; i++) {
            XSNPRINTF(buf, sizeof(buf), "%d.organizationName", i);
            ret = CheckDisName(conf, sect, name, buf, NID_organizationName,
                    CTC_UTF8, noPrompt);
            if (ret != WOLFCLU_SUCCESS) {
                break;
            }
        }
    }

    if (ret == WOLFCLU_SUCCESS) {
        ret = CheckDisName(conf, sect, name, "organizationalUnitName",
                NID_organizationalUnitName, CTC_UTF8, noPrompt);
    }

    if (ret == WOLFCLU_SUCCESS) {
        ret = CheckDisName(conf, sect, name, "commonName", NID_commonName,
                CTC_UTF8, noPrompt);
    }

    if (ret == WOLFCLU_SUCCESS) {
        ret = CheckDisName(conf, sect, name, "CN", NID_commonName, CTC_UTF8,
                noPrompt);
    }

    if (ret == WOLFCLU_SUCCESS) {
        ret = CheckDisName(conf, sect, name, "emailAddress", NID_emailAddress,
                CTC_UTF8, noPrompt);
    }

    if (ret == WOLFCLU_SUCCESS) {
        ret = CheckDisName(conf, sect, name, "name", NID_name,
                CTC_UTF8, noPrompt);
    }

    if (ret == WOLFCLU_SUCCESS) {
        ret = CheckDisName(conf, sect, name, "surname", NID_surname,
                CTC_UTF8, noPrompt);
    }

    if (ret == WOLFCLU_SUCCESS) {
        ret = CheckDisName(conf, sect, name, "initials", NID_initials,
                CTC_UTF8, noPrompt);
    }

    if (ret == WOLFCLU_SUCCESS) {
        ret = CheckDisName(conf, sect, name, "givenName", NID_givenName,
                CTC_UTF8, noPrompt);
    }

    if (ret == WOLFCLU_SUCCESS) {
        ret = CheckDisName(conf, sect, name, "dnQualifier", NID_dnQualifier,
                CTC_UTF8, noPrompt);
    }

    if (ret == WOLFCLU_SUCCESS) {
        ret = wolfSSL_X509_REQ_set_subject_name(x509, name);
    }

    wolfSSL_X509_NAME_free(name);
    return ret;
}


/* Make a new WOLFSSL_X509 based off of the config file read */
int wolfCLU_readConfig(WOLFSSL_X509* x509, char* config, char* sect, char* ext)
{
    int ret = WOLFCLU_SUCCESS;
    WOLFSSL_CONF *conf = NULL;
    long line = 0;
    long defaultBits = 0;
    char *defaultKey = NULL;
    int noPrompt = 0;
    char *curnt;

    conf = wolfSSL_NCONF_new(NULL);
    wolfSSL_NCONF_load(conf, config, &line);

    /* check if no prompting */
    curnt = wolfSSL_NCONF_get_string(conf, sect, "prompt");
    if (curnt != NULL && XSTRSTR(curnt, "no")) {
        noPrompt = 1;
    }

    wolfSSL_NCONF_get_number(conf, sect, "default_bits", &defaultBits);
    defaultKey = wolfSSL_NCONF_get_string(conf, sect, "default_keyfile");

    wolfCLU_setAttributes(x509, conf,
            wolfSSL_NCONF_get_string(conf, sect, "attributes"));
    if (ext == NULL) {
        /* Note: we capture this return code because the !WOLFSSL_CERT_EXT stub
         * of wolfCLU_setExtensions gracefully returns SUCCESS when the string
         * is NULL, but fails loudly if an extension section IS requested and
         * WOLFSSL_CERT_EXT is disabled. These two behaviors are coupled. */
        ret = wolfCLU_setExtensions(x509, conf,
            wolfSSL_NCONF_get_string(conf, sect, "x509_extensions"));
    }
    else {
        /* extension was specifically set, error out if not found */
        if (wolfSSL_NCONF_get_section(conf, ext) == NULL) {
            wolfCLU_LogError("Unable to find certificate extension "
                    "section %s", ext);
            ret = WOLFCLU_FATAL_ERROR;
        }
        else {
            ret = wolfCLU_setExtensions(x509, conf, ext);
        }
    }

    if (ret == WOLFCLU_SUCCESS) {
        ret = wolfCLU_setDisNames(x509, conf,
            wolfSSL_NCONF_get_string(conf, sect, "distinguished_name"),
            noPrompt);
    }

    (void)defaultKey;
    wolfSSL_NCONF_free(conf);
    return ret;
}


int wolfCLU_GetTypeFromPKEY(WOLFSSL_EVP_PKEY* key)
{
    int keyType = 0;

    switch (wolfSSL_EVP_PKEY_base_id(key)) {
        case EVP_PKEY_RSA:
            keyType = RSAk;
            break;

        case EVP_PKEY_DSA:
            keyType = DSAk;
            break;

        case EVP_PKEY_EC:
            keyType = ECDSAk;
            break;

        case EVP_PKEY_DH:
            keyType = DHk;
            break;

#ifdef HAVE_DILITHIUM
        case EVP_PKEY_DILITHIUM:
            /* one marker for every ML-DSA level: signing takes the level
             * from the key. */
            keyType = WOLFCLU_KEYTYPE_MLDSA;
            break;
#endif
    }

    /* 0 means no key was given. A key of a type wolfCLU does not map is -1, so
     * callers can tell it apart from having no key at all. */
    if (keyType == 0 && key != NULL) {
        keyType = -1;
    }
    return keyType;
}


int wolfCLU_PKeyAddMlDsaPub(WOLFSSL_EVP_PKEY** pkey)
{
    int ret = WOLFCLU_SUCCESS;
    /* the wc_MlDsaKey calls need the ML-DSA headers, which HAVE_DILITHIUM
     * brings in, so the probe alone is not enough */
#if defined(WOLFCLU_HAVE_MLDSA_DERIVE_PUB) && defined(HAVE_DILITHIUM)
    wc_MlDsaKey* key = NULL;
    WOLFSSL_EVP_PKEY* full = NULL;
    const unsigned char* p;
    byte*  der = NULL;
    byte*  out = NULL;
    int    derSz = 0;
    int    outSz = WC_MLDSA_87_BOTH_KEY_DER_SIZE;
    word32 idx = 0;

    if (pkey == NULL || *pkey == NULL ||
            wolfSSL_EVP_PKEY_base_id(*pkey) != EVP_PKEY_DILITHIUM) {
        return WOLFCLU_SUCCESS;
    }

    derSz = wolfSSL_i2d_PrivateKey(*pkey, &der);
    if (derSz <= 0) {
        wolfCLU_LogError("Unable to encode the ML-DSA private key");
        ret = WOLFCLU_FATAL_ERROR;
    }

    if (ret == WOLFCLU_SUCCESS) {
        key = (wc_MlDsaKey*)XMALLOC(sizeof(wc_MlDsaKey), HEAP_HINT,
                DYNAMIC_TYPE_TMP_BUFFER);
        out = (byte*)XMALLOC(outSz, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
        if (key == NULL || out == NULL ||
                wc_MlDsaKey_Init(key, HEAP_HINT, INVALID_DEVID) != 0) {
            wolfCLU_LogError("Unable to set up the ML-DSA key");
            XFREE(key, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
            key = NULL;
            ret = WOLFCLU_FATAL_ERROR;
        }
    }

    /* genkey writes the private key without its public key. This round-trips
     * the key through DER to get a wc_MlDsaKey from the EVP key, then derives
     * the public key. A public key embedded in the PKCS#8 is never used:
     * wolfSSL ignores it for a key with its seed, and refuses an
     * expanded-only key that carries one before this runs. */
    if (ret == WOLFCLU_SUCCESS &&
            (wc_MlDsaKey_PrivateKeyDecode(key, der, (word32)derSz, &idx) != 0 ||
             wc_MlDsaKey_MakePublicKey(key) != 0)) {
        wolfCLU_LogError("Unable to derive the ML-DSA public key");
        ret = WOLFCLU_FATAL_ERROR;
    }

    if (ret == WOLFCLU_SUCCESS) {
        outSz = wc_MlDsaKey_KeyToDer(key, out, (word32)outSz);
        if (outSz <= 0) {
            wolfCLU_LogError("Unable to encode the ML-DSA key with its "
                    "public key");
            ret = WOLFCLU_FATAL_ERROR;
        }
    }

    if (ret == WOLFCLU_SUCCESS) {
        p = out;
        full = wolfSSL_d2i_PrivateKey(EVP_PKEY_DILITHIUM, NULL, &p, outSz);
        if (full == NULL) {
            wolfCLU_LogError("Unable to load the ML-DSA key with its "
                    "public key");
            ret = WOLFCLU_FATAL_ERROR;
        }
    }

    if (ret == WOLFCLU_SUCCESS) {
        wolfSSL_EVP_PKEY_free(*pkey);
        *pkey = full;
    }

    if (key != NULL) {
        wc_MlDsaKey_Free(key);
        XFREE(key, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    }
    if (out != NULL) {
        wolfCLU_ForceZero(out, WC_MLDSA_87_BOTH_KEY_DER_SIZE);
        XFREE(out, HEAP_HINT, DYNAMIC_TYPE_TMP_BUFFER);
    }
    if (der != NULL) {
        /* a failed i2d can return a negative size; only zero real bytes */
        if (derSz > 0) {
            wolfCLU_ForceZero(der, (unsigned int)derSz);
        }
        XFREE(der, HEAP_HINT, DYNAMIC_TYPE_OPENSSL);
    }
#else
    /* this wolfSSL has no wc_MlDsaKey_MakePublicKey (detected by configure or
     * by the header macro), so the key is left as it was loaded. wolfSSL
     * decides whether it can use the key. */
    (void)pkey;
#endif
    return ret;
}

#endif /* !WOLFCLU_NO_FILESYSTEM */
