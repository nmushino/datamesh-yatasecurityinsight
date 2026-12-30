package io.quarkusdroneshop.yata.model;

/** 確認1件の状態。NOT_RUN と ERROR は「問題なし」ではない。 */
public enum Status { PASSED, FAILED, NOT_RUN, ERROR }
