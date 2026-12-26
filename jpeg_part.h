/*
 *  One piece of a larger picture, for a filter that puts pieces together (a tile
 *  of a slide or of a map). No GPAC type here.
 */
#ifndef JPEG_PART_H
#define JPEG_PART_H

#include <stddef.h>

typedef struct JpegPart JpegPart;

/* Reads the header. reduce: the sides may be divided by 2 to that power, up to 3,
 * which the decoder does faster than a decoding at full size. comps is 1,
 * 3 (R, G, B) or 4 (as they are). Returns NULL if it is no picture of these. The data are used until
 * jpeg_part_read(). */
JpegPart *jpeg_part_open(const unsigned char *data, size_t size, unsigned int reduce,
                         unsigned int *width, unsigned int *height, unsigned int *comps);

/* Fills rgb, width * height * comps bytes, and closes. Returns 0 or -1. rgb may be
 * NULL, to close only. */
int jpeg_part_read(JpegPart *p, unsigned char *rgb);

#endif
