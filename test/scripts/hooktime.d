/* Time spent in the four packet hooks of aod.ko, per call. */
fbt:aod:aod_check_in:entry, fbt:aod:aod_check_out:entry,
fbt:aod:aod_check_in6:entry, fbt:aod:aod_check_out6:entry
{ self->ts = timestamp; }

fbt:aod:aod_check_in:return, fbt:aod:aod_check_out:return,
fbt:aod:aod_check_in6:return, fbt:aod:aod_check_out6:return
/self->ts/
{
	this->d = timestamp - self->ts;
	@calls[probefunc] = count();
	@mean_ns[probefunc] = avg(this->d);
	@dist_ns[probefunc] = quantize(this->d);
	self->ts = 0;
}

END
{
	printf("calls\n"); printa("  %-16s %@d\n", @calls);
	printf("mean_ns\n"); printa("  %-16s %@d\n", @mean_ns);
	printf("distribution_ns\n"); printa(@dist_ns);
}
