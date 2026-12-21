/* Host-only adapter. Input is a 32-byte public root, an optional 64-byte
 * revocation ID and one token. Only the pinned fixture code goes in argv. */
#include <stdio.h>
#include <string.h>

#define BISCUIT_IMPLEMENTATION
#include "biscuit.h"

/* Semantics supplied by the sample 035 host. Return the receiver for a
 * unary call and a string comparison for a binary call. */
static bs_status sample_function(void *ctx, bs_term left, const bs_term *right,
                                 bs_symtab *symbols, bs_term *output) {
  (void)ctx;
  if (right == NULL) {
    *output = left;
    return BS_OK;
  }
  if (left.kind != BS_T_STRING || right->kind != BS_T_STRING) {
    return BS_ERR_TYPE;
  }
  const char *text =
      left.as.sym == right->as.sym ? "equal strings" : "different strings";
  output->kind = BS_T_STRING;
  return bs_symtab_intern(symbols, bs_span_make(text, strlen(text)),
                          &output->as.sym);
}

static const char *failure(bs_status status) {
  switch (status) {
  case BS_ERR_SIGNATURE:
    return "signature";
  case BS_ERR_MALFORMED:
    return "format";
  case BS_ERR_UNBOUND:
    return "invalid_block_rule";
  case BS_ERR_SHADOWED:
    return "shadowed_variable";
  case BS_ERR_OVERFLOW:
    return "overflow";
  case BS_ERR_TYPE:
    return "invalid_type";
  case BS_ERR_UNSUPPORTED:
    return "unsupported_algorithm";
  case BS_ERR_LIMIT:
    return "limit";
  case BS_ERR_NOMEM:
    return "scratch";
  default:
    return NULL;
  }
}

int main(int argc, char **argv) {
  static unsigned char arena[1024 * 1024];
  static unsigned char token[8193];
  unsigned char root[32], record[64];
  bs_span id;
  bs_request r = bs_request_default();
  size_t capacity = sizeof arena;
  const bs_function function = {bs_span_make("test", 4), sample_function, NULL};
  if (argc != 3 || fread(root, 1, sizeof root, stdin) != sizeof root) {
    return 2;
  }
  if (strcmp(argv[1], "revoke") == 0) {
    if (fread(record, 1, sizeof record, stdin) != sizeof record) {
      return 2;
    }
    id = bs_span_make(record, sizeof record);
    r.revoked = &id;
    r.revoked_count = 1;
  } else if (strcmp(argv[1], "scratch") == 0) {
    capacity = 1;
  } else if (strcmp(argv[1], "work") == 0) {
    r.limits.max_steps = 1;
  } else if (strcmp(argv[1], "base") != 0) {
    return 2;
  }
  size_t n = fread(token, 1, sizeof token, stdin);
  if (!n || n == sizeof token || ferror(stdin)) {
    return 2;
  }
  r.algorithms = BS_ALLOW_ED25519 | BS_ALLOW_P256 | BS_ALLOW_P384;
  r.root.alg = BS_ALG_ED25519;
  r.root.key = bs_span_make(root, sizeof root);
  r.token = bs_span_make(token, n);
  r.authorizer = bs_span_make(argv[2], strlen(argv[2]));
  r.functions = &function;
  r.function_count = 1;
  bs_decision d = bs_verify_and_authorize(&r, arena, capacity);
  if (bs_decision_allows(d) !=
      (d.status == BS_OK && d.kind == BS_DECISION_ALLOW)) {
    fputs("Inconsistent C decision helper\n", stderr);
    return 2;
  }
  if (d.status != BS_OK) {
    const char *label = failure(d.status);
    if (!label || d.kind != BS_DECISION_ERROR) {
      fprintf(stderr, "Unexpected C error %s (%d)\n", bs_strstatus(d.status),
              (int)d.kind);
      return 2;
    }
    puts(label);
  } else if (d.kind == BS_DECISION_ALLOW && d.has_policy && !d.failed_count) {
    printf("allow/%lu\n", (unsigned long)d.policy);
  } else if (d.kind == BS_DECISION_DENY && d.failed_count) {
    puts("unauthorized");
  } else if (d.kind == BS_DECISION_REVOKED) {
    puts("revoked");
  } else {
    fprintf(stderr, "Unrecognized decision %d\n", (int)d.kind);
    return 2;
  }
  return 0;
}
