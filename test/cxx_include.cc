/* check that pgpr.h can be included and linked from C++ */
#include "../pgpr.h"

int main()
{
    const char *s = pgprErrorStr(PGPR_OK);
    return s && *s == 'N' ? 0 : 1;
}
