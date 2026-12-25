--  Ada Crypto Library 2.0
--  SPDX-License-Identifier: Apache-2.0
--
--  AES-SIV (RFC 5297). It is built on the internals of AES-CMAC and so is
--  implemented as AES_CMAC.SIV; see there.

pragma SPARK_Mode (On);

with Adacrypt.AES_CMAC.SIV;

package Adacrypt.AES_SIV renames Adacrypt.AES_CMAC.SIV;
