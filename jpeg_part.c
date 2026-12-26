/* See jpeg_part.h. The colours are smoothed over the pixels that share them, as
 * libjpeg does by default; dec_jpeg.c does not, for whole pictures. */
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <jpeglib.h>

#include "jpeg_part.h"

#define MAX_PIXELS (400u * 1000 * 1000)

/* on the heap: longjmp() leaves the registers' copies of locals undefined */
struct JpegPart
{
	struct jpeg_decompress_struct j;
	struct jpeg_error_mgr mgr;
	jmp_buf back;
};

static void part_fails(j_common_ptr cinfo)
{
	longjmp(((JpegPart *)cinfo->client_data)->back, 1);
}

static void part_silent(j_common_ptr cinfo)
{
	(void)cinfo;
}

static void part_close(JpegPart *p)
{
	jpeg_destroy_decompress(&p->j);
	free(p);
}

JpegPart *jpeg_part_open(const unsigned char *data, size_t size, unsigned int reduce,
                         unsigned int *width, unsigned int *height, unsigned int *comps)
{
	JpegPart *p = (JpegPart *)calloc(1, sizeof(JpegPart));
	if (!p)
		return NULL;
	p->j.err = jpeg_std_error(&p->mgr);
	p->mgr.error_exit = part_fails;
	p->mgr.output_message = part_silent;
	p->j.client_data = p;
	if (setjmp(p->back))
	{
		part_close(p);
		return NULL;
	}
	jpeg_create_decompress(&p->j);
	p->j.client_data = p;
	jpeg_mem_src(&p->j, data, (unsigned long)size);
	jpeg_read_header(&p->j, TRUE);
	if (p->j.num_components != 1 && p->j.num_components != 3 && p->j.num_components != 4)
		longjmp(p->back, 1);
	p->j.scale_num = 8 >> (reduce > 3 ? 3 : reduce);
	p->j.scale_denom = 8;
	jpeg_calc_output_dimensions(&p->j);
	if (!p->j.output_width || !p->j.output_height || p->j.output_width > MAX_PIXELS / p->j.output_height)
		longjmp(p->back, 1);
	*width = p->j.output_width;
	*height = p->j.output_height;
	*comps = (unsigned int)p->j.num_components;
	return p;
}

int jpeg_part_read(JpegPart *p, unsigned char *rgb)
{
	if (!rgb || setjmp(p->back))
	{
		part_close(p);
		return -1;
	}
	jpeg_start_decompress(&p->j);
	while (p->j.output_scanline < p->j.output_height)
	{
		JSAMPROW row = rgb + (size_t)p->j.output_scanline * p->j.output_width * (size_t)p->j.num_components;
		jpeg_read_scanlines(&p->j, &row, 1);
	}
	part_close(p);
	return 0;
}
