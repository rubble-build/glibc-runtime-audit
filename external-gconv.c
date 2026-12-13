#include <gconv.h>
#include <unistd.h>

int gconv_init(struct __gconv_step *step) {
    (void)step;
    _exit(99);
}
int gconv(struct __gconv_step *step, struct __gconv_step_data *data,
          const unsigned char **input, const unsigned char *end,
          unsigned char **output, size_t *irreversible, int flush, int last) {
    (void)step; (void)data; (void)input; (void)end; (void)output;
    (void)irreversible; (void)flush; (void)last;
    _exit(99);
}
