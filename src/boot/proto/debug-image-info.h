/* SPDX-License-Identifier: LGPL-2.1-or-later */
#pragma once

#include "proto/loaded-image.h"

#define EFI_DEBUG_IMAGE_INFO_TABLE_GUID \
        GUID_DEF(0x49152e77, 0x1ada, 0x4764, 0xb7, 0xa2, 0x7a, 0xfe, 0xfe, 0xd9, 0x5e, 0x8b)

#define EFI_DEBUG_IMAGE_INFO_UPDATE_IN_PROGRESS 0x01U
#define EFI_DEBUG_IMAGE_INFO_TYPE_NORMAL        0x01U

typedef struct {
        uint32_t ImageInfoType;
        EFI_LOADED_IMAGE_PROTOCOL *LoadedImageProtocolInstance;
        EFI_HANDLE ImageHandle;
} EFI_DEBUG_IMAGE_INFO_NORMAL;

typedef union {
        uint32_t *ImageInfoType;
        EFI_DEBUG_IMAGE_INFO_NORMAL *NormalImage;
} EFI_DEBUG_IMAGE_INFO;

typedef struct {
        volatile uint32_t UpdateStatus;
        uint32_t TableSize;
        EFI_DEBUG_IMAGE_INFO *EfiDebugImageInfoTable;
} EFI_DEBUG_IMAGE_INFO_TABLE_HEADER;
