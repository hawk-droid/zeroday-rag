#include <stdlib.h>
#include <string.h>

typedef struct { unsigned char *px; unsigned w, h; } image_t;

/* Allocates a canvas for an image whose dimensions come from the file header. */
image_t *canvas_new(unsigned w, unsigned h) {
    image_t *img = malloc(sizeof *img);
    if (!img) return NULL;
    img->w = w;
    img->h = h;
    img->px = malloc(w * h * 4);
    if (!img->px) { free(img); return NULL; }
    memset(img->px, 0, (size_t)w * h * 4);
    return img;
}
