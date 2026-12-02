from celery import shared_task

from dnslab.demo import execute_midterm_review_run, fire_demo_mutation_event, poll_demo_run


@shared_task(name="dnslab.tasks.fire_demo_mutation_event")
def fire_demo_mutation_event_task(event_id):
    return fire_demo_mutation_event(event_id)


@shared_task(name="dnslab.tasks.poll_demo_run")
def poll_demo_run_task(run_id):
    return poll_demo_run(run_id)


@shared_task(name="dnslab.tasks.run_midterm_review_run")
def run_midterm_review_run_task(run_id):
    return execute_midterm_review_run(run_id)
