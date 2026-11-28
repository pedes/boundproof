from jinja2 import Environment, select_autoescape

ENV = Environment(autoescape=select_autoescape(default=True))
