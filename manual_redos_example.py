import re

subject = 'a' * 64
x = re.search(r'(.|[abc])+z', subject)  
print(x)
